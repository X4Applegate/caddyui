// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
)

// stableOrderAdmin is a fake Caddy admin API that keeps the last /load body
// as the live config and serves GET /config/<path> from it, so repeated syncs
// see what the previous one loaded, as they do against a real Caddy.
type stableOrderAdmin struct {
	mu    sync.Mutex
	live  string
	loads []string
}

func (a *stableOrderAdmin) handler(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/load":
		b, _ := io.ReadAll(r.Body)
		a.loads = append(a.loads, string(b))
		a.live = string(b)
		_, _ = io.WriteString(w, "{}")
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/config"):
		var cur any
		_ = json.Unmarshal([]byte(a.live), &cur)
		for _, part := range strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/config"), "/"), "/") {
			if part == "" {
				continue
			}
			m, ok := cur.(map[string]any)
			if !ok {
				cur = nil
				break
			}
			cur = m[part]
		}
		b, _ := json.Marshal(cur)
		_, _ = w.Write(b)
	default: // subtree writes repeat what /load already applied
		_, _ = io.WriteString(w, "{}")
	}
}

// T-1404: every list in the synced config that CaddyUI builds from a map
// (srv0.automatic_https.skip_certificates, srv0.logs.skip_hosts, the DNS-01
// automation policies, a redirect host's header "delete" list) must come out
// in the same order every time. Caddy's /load skips the reload only when the
// new config is byte-identical to the running one, so a list in random order
// turned every unchanged sync into a full Caddy reload.
func TestUnchangedSyncLoadsByteIdenticalConfig(t *testing.T) {
	admin := &stableOrderAdmin{live: `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`}
	ts := httptest.NewServer(http.HandlerFunc(admin.handler))
	t.Cleanup(ts.Close)

	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	serverID, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "edge", AdminURL: ts.URL, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		settingRoute53AccessKeyID:     "AKIAEXAMPLE",
		settingRoute53SecretAccessKey: "secret",
	} {
		if err := models.SetSetting(conn, key, value); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{DB: conn, Caddy: newCaddyClient(ts.URL, "", "")}

	// Enough entries in each list that a random order cannot repeat by
	// chance across the syncs below.
	cert := models.Certificate{Name: "custom", Domains: "custom.example.test", Source: models.CertSourcePath, CertPath: "/certs/fullchain.pem", KeyPath: "/certs/privkey.pem"}
	certID, err := models.CreateCertificate(conn, serverID, 0, &cert)
	if err != nil {
		t.Fatal(err)
	}
	var wantSkipCerts, wantSkipLogs []string
	for i := 0; i < 8; i++ {
		d := fmt.Sprintf("c%d.example.test", i)
		wantSkipCerts = append(wantSkipCerts, d)
		p := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "app", ForwardPort: 8080, Enabled: true, SSLEnabled: true, CertificateID: certID}
		if _, err := models.CreateProxyHost(conn, serverID, 0, &p); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 8; i++ {
		d := fmt.Sprintf("quiet%d.example.test", i)
		wantSkipLogs = append(wantSkipLogs, d)
		p := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "app", ForwardPort: 8080, Enabled: true, SSLEnabled: true, DisableAccessLog: true}
		if _, err := models.CreateProxyHost(conn, serverID, 0, &p); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 6; i++ {
		p := models.ProxyHost{Domains: fmt.Sprintf("z%d.example.test", i), ForwardScheme: "http", ForwardHost: "app", ForwardPort: 8080, Enabled: true, SSLEnabled: true, DNSProvider: dns.Route53, DNSZoneID: fmt.Sprintf("ZONE%d", i), DNSSkipRecord: true}
		if _, err := models.CreateProxyHost(conn, serverID, 0, &p); err != nil {
			t.Fatal(err)
		}
	}
	rd := models.RedirectionHost{Domains: "old.example.test", ForwardScheme: "https", ForwardDomain: "new.example.test", ForwardHTTPCode: 301, Enabled: true, SSLEnabled: true,
		CustomRespHeaders: `{"X-A":"","X-B":"","X-C":"","X-D":"","X-E":"","X-F":"","X-Keep":"1"}`}
	if _, err := models.CreateRedirectionHost(conn, serverID, 0, &rd); err != nil {
		t.Fatal(err)
	}

	const syncs = 8
	for i := 0; i < syncs; i++ {
		if err := s.syncCaddy(serverID, false); err != nil {
			t.Fatalf("sync %d: %v", i+1, err)
		}
	}
	admin.mu.Lock()
	loads := append([]string(nil), admin.loads...)
	admin.mu.Unlock()
	if len(loads) != syncs {
		t.Fatalf("loads = %d, want %d", len(loads), syncs)
	}
	for i := 1; i < len(loads); i++ {
		if loads[i] != loads[0] {
			t.Fatalf("sync %d loaded a different config than sync 1 from the same database; Caddy would reload:\nfirst:  %s\nlater:  %s", i+1, loads[0], loads[i])
		}
	}

	// The lists are really there, sorted, so the comparison above is not
	// vacuous.
	var cfg map[string]any
	if err := json.Unmarshal([]byte(loads[0]), &cfg); err != nil {
		t.Fatal(err)
	}
	srv0 := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)
	if got := stringsOf(srv0["automatic_https"].(map[string]any)["skip_certificates"]); !reflect.DeepEqual(got, wantSkipCerts) {
		t.Errorf("skip_certificates = %v, want %v", got, wantSkipCerts)
	}
	if got := stringsOf(srv0["logs"].(map[string]any)["skip_hosts"]); !reflect.DeepEqual(got, wantSkipLogs) {
		t.Errorf("logs.skip_hosts = %v, want %v", got, wantSkipLogs)
	}
	policies, _ := cfg["apps"].(map[string]any)["tls"].(map[string]any)["automation"].(map[string]any)["policies"].([]any)
	var zones []string
	for _, p := range policies {
		issuers, _ := p.(map[string]any)["issuers"].([]any)
		for _, is := range issuers {
			challenges, _ := is.(map[string]any)["challenges"].(map[string]any)
			dnsCh, _ := challenges["dns"].(map[string]any)
			provider, _ := dnsCh["provider"].(map[string]any)
			if z, ok := provider["hosted_zone_id"].(string); ok {
				zones = append(zones, z)
			}
		}
	}
	if len(zones) != 6 || !sort.StringsAreSorted(zones) {
		t.Errorf("Route53 policy zones = %v, want 6 in bucket order", zones)
	}
	if !strings.Contains(loads[0], `"delete":["X-A","X-B","X-C","X-D","X-E","X-F"]`) {
		t.Errorf("redirect host's response header delete list is missing or unsorted:\n%s", loads[0])
	}
}

func stringsOf(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// T-1404: the builders return their lists sorted, whatever order the hosts
// come in.
func TestSkipListsAreSorted(t *testing.T) {
	certs := []models.Certificate{{Source: models.CertSourceManaged, Domains: "*.w.example.test"}}
	proxies := []models.ProxyHost{
		{Domains: "zz.example.test,aa.example.test", CertificateID: 3},
		{Domains: "mm.example.test", CertificateID: 3, Enabled: true, DisableAccessLog: true},
		{Domains: "b.w.example.test", Enabled: true, SSLEnabled: true, DisableAccessLog: true},
		{Domains: "a.w.example.test", Enabled: true, SSLEnabled: true, DisableAccessLog: true},
	}
	redirs := []models.RedirectionHost{{Domains: "kk.example.test", CertificateID: 3}}
	for i := 0; i < 20; i++ {
		got := stringsOf(buildSkipCertificates(proxies, redirs, nil, certs))
		want := []string{"a.w.example.test", "aa.example.test", "b.w.example.test", "kk.example.test", "mm.example.test", "zz.example.test"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("skip_certificates = %v, want %v", got, want)
		}
		gotLogs := stringsOf(buildSkipAccessLogs(proxies))
		wantLogs := []string{"a.w.example.test", "b.w.example.test", "mm.example.test"}
		if !reflect.DeepEqual(gotLogs, wantLogs) {
			t.Fatalf("skip_hosts = %v, want %v", gotLogs, wantLogs)
		}
	}
	if got := buildSkipCertificates(nil, nil, nil, nil); got == nil || len(got) != 0 {
		t.Fatalf("empty skip list = %#v, want an empty non-nil list", got)
	}
}
