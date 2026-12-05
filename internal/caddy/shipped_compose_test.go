// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// T-1012: the shipped docker-compose.yml puts Caddy's admin API on a unix
// socket in a volume only caddy and caddyui mount. A wildcard TCP bind
// (CADDY_ADMIN=0.0.0.0:2019, the old default) turns Caddy's Host check off
// and lets anything that reaches the caddy container on port 2019 rewrite
// Caddy's config. These checks keep the default from drifting back.
//
// T-1020: the compose file is parsed as YAML and compared structurally, so a
// harmless reformat (quoting, indentation, key order, comments) doesn't break
// the test.

const (
	shippedAdminSock = "unix//run/caddy-admin/admin.sock|0660"
	shippedAdminURL  = "unix:///run/caddy-admin/admin.sock"
	shippedAdminVol  = "caddy_admin:/run/caddy-admin"
)

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
	Volumes  map[string]any            `yaml:"volumes"`
}

type composeService struct {
	Ports       []string          `yaml:"ports"`
	Volumes     []string          `yaml:"volumes"`
	Environment map[string]string `yaml:"environment"`
	Command     []string          `yaml:"command"`
}

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func parseCompose(t *testing.T, name, src string) composeFile {
	t.Helper()
	var c composeFile
	if err := yaml.Unmarshal([]byte(src), &c); err != nil {
		t.Fatalf("%s: parse compose YAML: %v", name, err)
	}
	return c
}

func service(t *testing.T, c composeFile, name string) composeService {
	t.Helper()
	s, ok := c.Services[name]
	if !ok {
		t.Fatalf("service %q not found", name)
	}
	return s
}

func hasEntry(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// publishesAdminPort reports whether a short-syntax port mapping exposes
// container port 2019, and whether that binding is loopback-only.
func publishesAdminPort(p string) (published, loopback bool) {
	spec := strings.TrimSuffix(strings.TrimSuffix(p, "/tcp"), "/udp")
	parts := strings.Split(spec, ":")
	if parts[len(parts)-1] != "2019" {
		return false, false
	}
	return true, len(parts) == 3 && (parts[0] == "127.0.0.1" || parts[0] == "[::1]")
}

func TestShippedComposeAdminOnUnixSocket(t *testing.T) {
	c := parseCompose(t, "docker-compose.yml", readRepoFile(t, "docker-compose.yml"))
	caddySvc := service(t, c, "caddy")
	uiSvc := service(t, c, "caddyui")

	if got := caddySvc.Environment["CADDY_ADMIN"]; got != shippedAdminSock {
		t.Errorf("caddy CADDY_ADMIN = %q, want %q", got, shippedAdminSock)
	}
	if got := uiSvc.Environment["CADDY_ADMIN_URL"]; got != shippedAdminURL {
		t.Errorf("caddyui CADDY_ADMIN_URL = %q, want %q", got, shippedAdminURL)
	}
	if got := uiSvc.Environment["CADDYUI_CADDY_DIAL_HOST"]; got != "caddy" {
		t.Errorf("caddyui CADDYUI_CADDY_DIAL_HOST = %q, want %q", got, "caddy")
	}

	script := strings.Join(caddySvc.Command, "\n")
	for _, want := range []string{"chgrp 10001 /run/caddy-admin", "chmod 2750 /run/caddy-admin"} {
		if !strings.Contains(script, want) {
			t.Errorf("caddy command lacks %q", want)
		}
	}

	if _, ok := c.Volumes["caddy_admin"]; !ok {
		t.Errorf("shipped compose does not declare the caddy_admin volume")
	}
	// The socket volume is shared by exactly caddy and caddyui.
	for name, s := range c.Services {
		mounted := hasEntry(s.Volumes, shippedAdminVol)
		wantMounted := name == "caddy" || name == "caddyui"
		if mounted != wantMounted {
			t.Errorf("service %q mounts caddy_admin = %v, want %v", name, mounted, wantMounted)
		}
		for _, p := range s.Ports {
			if pub, _ := publishesAdminPort(p); pub {
				t.Errorf("service %q publishes admin port 2019 (%q)", name, p)
			}
		}
		for k, v := range s.Environment {
			if strings.Contains(v, "0.0.0.0:2019") || strings.Contains(v, "http://caddy:2019") || strings.HasSuffix(v, "|0666") {
				t.Errorf("service %q env %s = %q uses the old TCP/world-writable admin default", name, k, v)
			}
		}
	}
}

var yamlFence = regexp.MustCompile("(?s)```ya?ml\\n(.*?)```")

// The quick-start compose examples in the docs match the shipped default.
// Docs are prose with fenced snippets, so plain string checks stay here.
func TestDocsComposeExamplesUseAdminSocket(t *testing.T) {
	for _, name := range []string{"README.md", "docs/dockerhub.md", "SECURITY.md"} {
		doc := readRepoFile(t, name)
		for _, want := range []string{
			`CADDY_ADMIN: "` + shippedAdminSock + `"`,
			"CADDY_ADMIN_URL: " + shippedAdminURL,
			"- " + shippedAdminVol,
			"chgrp 10001 /run/caddy-admin",
		} {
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

// docs/dockerhub-caddy.md documents the Caddy image on its own. Its compose
// snippet may publish the admin API for a standalone node, but only on
// loopback, and its prose must point co-located setups at the unix socket.
func TestDockerHubCaddyDoc(t *testing.T) {
	const name = "docs/dockerhub-caddy.md"
	doc := readRepoFile(t, name)
	for _, want := range []string{`CADDY_ADMIN: "` + shippedAdminSock + `"`, "CADDY_ADMIN_URL=" + shippedAdminURL} {
		if !strings.Contains(doc, want) {
			t.Errorf("%s lacks %q", name, want)
		}
	}
	if strings.Contains(doc, `|0666"`) {
		t.Errorf("%s recommends a world-writable (0666) admin socket", name)
	}
	snippets := 0
	for _, m := range yamlFence.FindAllStringSubmatch(doc, -1) {
		if !strings.Contains(m[1], "services:") {
			continue
		}
		snippets++
		c := parseCompose(t, name, m[1])
		for svc, s := range c.Services {
			for _, p := range s.Ports {
				if pub, lo := publishesAdminPort(p); pub && !lo {
					t.Errorf("%s: service %q publishes admin port 2019 beyond loopback (%q)", name, svc, p)
				}
			}
			if v := s.Environment["CADDY_ADMIN"]; strings.HasPrefix(v, "0.0.0.0:") {
				t.Errorf("%s: service %q sets CADDY_ADMIN=%q", name, svc, v)
			}
		}
	}
	if snippets == 0 {
		t.Errorf("%s: no compose snippet found", name)
	}
}

func TestPublishesAdminPort(t *testing.T) {
	for _, tc := range []struct {
		in      string
		pub, lo bool
	}{
		{"2019:2019", true, false},
		{"0.0.0.0:2019:2019", true, false},
		{"127.0.0.1:2019:2019", true, true},
		{"127.0.0.1:2019:2019/tcp", true, true},
		{"10.8.0.2:2019:2019", true, false},
		{"443:443", false, false},
		{"2019:8080", false, false},
	} {
		pub, lo := publishesAdminPort(tc.in)
		if pub != tc.pub || lo != tc.lo {
			t.Errorf("publishesAdminPort(%q) = %v,%v want %v,%v", tc.in, pub, lo, tc.pub, tc.lo)
		}
	}
}
