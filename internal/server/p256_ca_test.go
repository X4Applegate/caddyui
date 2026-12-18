// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1013 fixtures: a generated chain with chosen key types per level.

type testCert struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

func newTestKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var (
		k   crypto.Signer
		err error
	)
	switch kind {
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		t.Fatalf("unknown key kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issueTestCert creates a certificate for cn with a key of kind, signed by
// parent (self-signed when parent is nil). isCA marks a CA certificate.
func issueTestCert(t *testing.T, cn, kind string, isCA bool, parent *testCert, dnsNames ...string) *testCert {
	t.Helper()
	key := newTestKey(t, kind)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(60 * 24 * time.Hour),
		DNSNames:              dnsNames,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{cert: c, der: der, key: key}
}

// chainOf builds leaf ← intermediate ← root with the given key kinds and
// returns the certs leaf first (root included, as some servers send it).
func chainOf(t *testing.T, leafKind, interKind, rootKind string, names ...string) []*testCert {
	t.Helper()
	if len(names) == 0 {
		names = []string{"site.example.test"}
	}
	root := issueTestCert(t, "Test Root "+rootKind, rootKind, true, nil)
	inter := issueTestCert(t, "Test Intermediate "+interKind, interKind, true, root)
	leaf := issueTestCert(t, names[0], leafKind, false, inter, names...)
	return []*testCert{leaf, inter, root}
}

func x509s(chain []*testCert) []*x509.Certificate {
	out := make([]*x509.Certificate, len(chain))
	for i, c := range chain {
		out[i] = c.cert
	}
	return out
}

func chainPEM(chain []*testCert) string {
	var b strings.Builder
	for _, c := range chain {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.der})
	}
	return b.String()
}

func TestP256CAsInChain(t *testing.T) {
	cases := []struct {
		name                string
		leaf, inter, root   string
		want                []string
		onlyLeafAndIntermed bool
	}{
		{name: "P-256 CA", leaf: "p256", inter: "p256", root: "p384", want: []string{"Test Intermediate p256"}},
		{name: "P-256 root sent", leaf: "p384", inter: "p384", root: "p256", want: []string{"Test Root p256"}},
		{name: "P-384 CA", leaf: "p384", inter: "p384", root: "p384"},
		{name: "RSA CA", leaf: "rsa", inter: "rsa", root: "rsa"},
		{name: "P-256 leaf under P-384 CA", leaf: "p256", inter: "p384", root: "p384"},
		{name: "P-256 leaf under RSA CA", leaf: "p256", inter: "rsa", root: "rsa", onlyLeafAndIntermed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := x509s(chainOf(t, tc.leaf, tc.inter, tc.root))
			if tc.onlyLeafAndIntermed {
				chain = chain[:2]
			}
			got := p256CAsInChain(chain)
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("p256CAsInChain = %v, want %v", got, tc.want)
			}
		})
	}
	// A P-256 leaf alone (no CA sent) is never flagged.
	leafOnly := x509s(chainOf(t, "p256", "p256", "p256"))[:1]
	if got := p256CAsInChain(leafOnly); got != nil {
		t.Fatalf("leaf only: got %v", got)
	}
}

func TestParsePEMChainReadsEveryCertificate(t *testing.T) {
	chain := chainOf(t, "p256", "p256", "rsa")
	pemData := "junk\n" + chainPEM(chain[:1]) + "-----BEGIN PRIVATE KEY-----\neA==\n-----END PRIVATE KEY-----\n" + chainPEM(chain[1:])
	got := parsePEMChain(pemData)
	if len(got) != 3 || !got[1].Equal(chain[1].cert) {
		t.Fatalf("parsePEMChain returned %d certs", len(got))
	}
	if cas := p256CAsInChain(got); len(cas) != 1 || cas[0] != "Test Intermediate p256" {
		t.Fatalf("flagged %v", cas)
	}
}

// startChainTLSFixture serves chain (leaf first) on a loopback port.
func startChainTLSFixture(t *testing.T, chain []*testCert) string {
	t.Helper()
	var ders [][]byte
	for _, c := range chain {
		ders = append(ders, c.der)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: ders, PrivateKey: chain[0].key}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				_ = c.Close()
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

// The probe, Inspect, the list check and the dashboard all see a P-256
// intermediate the node serves, and none of them flag a P-384 chain.
func TestP256CAFlaggedThroughProbeInspectAndDashboard(t *testing.T) {
	bad := chainOf(t, "p256", "p256", "p384", "files.example.test")
	addr := startChainTLSFixture(t, bad[:2])
	s := newProbeTestServer(t, addr)
	servers, _ := models.ListCaddyServers(s.DB)
	serverID := servers[0].ID

	pathCert := models.Certificate{Name: "path", Domains: "files.example.test", Source: models.CertSourcePath, CertPath: "/nonexistent/fullchain.pem", KeyPath: "/nonexistent/privkey.pem"}
	id, err := models.CreateCertificate(s.DB, serverID, 0, &pathCert)
	if err != nil {
		t.Fatal(err)
	}
	pathCert.ID = id
	info := s.probeCustomCertificate(serverID, pathCert)
	if len(info.P256CAs) != 1 || info.P256CAs[0] != "Test Intermediate p256" {
		t.Fatalf("probe P256CAs = %v (status %s, err %s)", info.P256CAs, info.Status, info.Error)
	}
	if err := s.storeCertificateProbe(info); err != nil {
		t.Fatal(err)
	}
	if got := s.certificateProbeFor(id); got == nil || len(got.P256CAs) != 1 {
		t.Fatalf("stored probe lost P256CAs: %+v", got)
	}
	data := map[string]any{}
	s.fillCertificateInspectData(data, id, pathCert)
	if cas, _ := data["P256CAs"].([]string); len(cas) != 1 {
		t.Fatalf("inspect (from probe) P256CAs = %v", data["P256CAs"])
	}
	if data["P256CAWarning"] != p256CAWarning {
		t.Fatalf("inspect warning = %v", data["P256CAWarning"])
	}

	// A stored PEM with a P-384 chain is not flagged, even with a P-256 leaf.
	good := chainOf(t, "p256", "p384", "p384", "good.example.test")
	pemCert := models.Certificate{Name: "pem", Domains: "good.example.test", Source: models.CertSourcePEM, CertPEM: chainPEM(good[:2]), KeyPEM: "x"}
	goodID, err := models.CreateCertificate(s.DB, serverID, 0, &pemCert)
	if err != nil {
		t.Fatal(err)
	}
	pemCert.ID = goodID
	data = map[string]any{}
	s.fillCertificateInspectData(data, goodID, pemCert)
	if cas, _ := data["P256CAs"].([]string); len(cas) != 0 {
		t.Fatalf("P-384 chain flagged on inspect: %v", cas)
	}

	// A stored PEM with a P-256 intermediate is flagged from the PEM itself.
	badPEM := models.Certificate{ID: 9999, Name: "bad", Domains: "bad.example.test, www.bad.example.test", Source: models.CertSourcePEM, CertPEM: chainPEM(bad)}
	hosts := s.p256CAHosts([]models.Certificate{pathCert, pemCert, badPEM, {ID: 1, Source: models.CertSourceManaged, Domains: "managed.example.test"}})
	want := "bad.example.test|files.example.test|www.bad.example.test"
	if strings.Join(hosts, "|") != want {
		t.Fatalf("p256CAHosts = %v, want %s", hosts, want)
	}

	recs := buildDashboardRecommendations(dashboardRecommendationInput{P256CAHosts: hosts, Now: time.Now()})
	rec, ok := findRecommendation(recs, "Certificates with a P-256 CA chain")
	if !ok || !strings.Contains(rec.Detail, "files.example.test") || !strings.Contains(rec.Detail, "15 Mar 2027") {
		t.Fatalf("dashboard recommendation = %+v (found %v)", rec, ok)
	}
	if recs := buildDashboardRecommendations(dashboardRecommendationInput{Now: time.Now()}); hasRecommendation(recs, "Certificates with a P-256 CA chain") {
		t.Fatal("recommendation shown with no affected hosts")
	}
}

func TestProbeManagedCertificateFlagsP256CA(t *testing.T) {
	bad := chainOf(t, "p384", "p256", "p384", "m.example.test")
	addr := startChainTLSFixture(t, bad[:2])
	// probeManagedCertificate dials <admin host>:443, so exercise the chain
	// dial directly here; the result fields are filled from the same call.
	chain, err := dialCertificateChain(addr, "m.example.test", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 || len(p256CAsInChain(chain)) != 1 {
		t.Fatalf("dialCertificateChain returned %d certs, flagged %v", len(chain), p256CAsInChain(chain))
	}
}

func TestNormalizeCertificateKeyType(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "p256": "", "P384": "p384", " rsa2048 ": "rsa2048", "rsa4096": "rsa4096",
		"ed25519": "ed25519", "rsa8192": "", "p384\"}": "", "secp384r1": "",
	} {
		if got := normalizeCertificateKeyType(in); got != want {
			t.Errorf("normalizeCertificateKeyType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithACMEKeyTypeOnlyTouchesACMEPolicies(t *testing.T) {
	policies := []map[string]any{
		{"subjects": []any{"a.example"}, "issuers": []any{map[string]any{"module": "acme"}}},
		{"subjects": []any{"b.example"}, "issuers": []any{map[string]any{"module": "internal"}}},
	}
	policies = append(policies, map[string]any{"subjects": []any{"z.example"}, "issuers": []any{map[string]any{"module": "zerossl"}, map[string]any{"module": "acme"}}})
	out := withACMEKeyType(policies, "")
	if _, ok := out[0]["key_type"]; ok {
		t.Fatal("Caddy default must write nothing")
	}
	out = withACMEKeyType(policies, "p384")
	if out[0]["key_type"] != "p384" {
		t.Fatalf("ACME policy key_type = %v", out[0]["key_type"])
	}
	if _, ok := out[1]["key_type"]; ok {
		t.Fatal("internal-CA policy must not get key_type")
	}
	if out[2]["key_type"] != "p384" {
		t.Fatal("ZeroSSL + ACME policy should get key_type")
	}
	// T-1023: the input maps are not changed.
	for i, p := range policies {
		if _, ok := p["key_type"]; ok {
			t.Fatalf("input policy %d was mutated: %v", i, p)
		}
	}
}

func automationPolicies(cfg map[string]any) []any {
	apps, _ := cfg["apps"].(map[string]any)
	tlsApp, _ := apps["tls"].(map[string]any)
	automation, _ := tlsApp["automation"].(map[string]any)
	p, _ := automation["policies"].([]any)
	return p
}

func TestApplyCatchAllKeyType(t *testing.T) {
	// Default on an empty config: nothing created.
	cfg := map[string]any{}
	if owned := applyCatchAllKeyType(cfg, "", ""); owned != "" || len(cfg) != 0 {
		t.Fatalf("default created config: %v (owned %q)", cfg, owned)
	}
	// Set: a catch-all is appended after subject policies, and is ours.
	cfg = map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{
		"policies": []any{map[string]any{"subjects": []any{"a.example"}}},
	}}}}
	owned := applyCatchAllKeyType(cfg, "p384", "")
	p := automationPolicies(cfg)
	if owned != "p384" || len(p) != 2 || p[1].(map[string]any)["key_type"] != "p384" || p[1].(map[string]any)["subjects"] != nil {
		t.Fatalf("policies after set = %v (owned %q)", p, owned)
	}
	// Idempotent: a second call changes our value, no second catch-all.
	owned = applyCatchAllKeyType(cfg, "rsa4096", owned)
	p = automationPolicies(cfg)
	if owned != "rsa4096" || len(p) != 2 || p[1].(map[string]any)["key_type"] != "rsa4096" {
		t.Fatalf("policies after change = %v", p)
	}
	// Back to default: the catch-all CaddyUI added goes away again.
	owned = applyCatchAllKeyType(cfg, "", owned)
	if p = automationPolicies(cfg); owned != "" || len(p) != 1 {
		t.Fatalf("policies after revert = %v", p)
	}
	// An admin's catch-all keeps its other fields; only key_type changes.
	cfg = map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{
		"policies": []any{map[string]any{"on_demand": true}},
	}}}}
	owned = applyCatchAllKeyType(cfg, "p384", "")
	p = automationPolicies(cfg)
	if len(p) != 1 || p[0].(map[string]any)["on_demand"] != true || p[0].(map[string]any)["key_type"] != "p384" {
		t.Fatalf("admin catch-all = %v", p)
	}
	owned = applyCatchAllKeyType(cfg, "", owned)
	p = automationPolicies(cfg)
	if len(p) != 1 || p[0].(map[string]any)["on_demand"] != true || p[0].(map[string]any)["key_type"] != nil {
		t.Fatalf("admin catch-all after revert = %v", p)
	}
	// A catch-all with the internal issuer is not touched.
	cfg = map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{
		"policies": []any{map[string]any{"issuers": []any{map[string]any{"module": "internal"}}}},
	}}}}
	applyCatchAllKeyType(cfg, "p384", "")
	if p = automationPolicies(cfg); len(p) != 1 || p[0].(map[string]any)["key_type"] != nil {
		t.Fatalf("internal catch-all changed: %v", p)
	}
}

// T-1023: a key_type an admin set by hand is never changed or removed,
// even when it is one of the values CaddyUI offers.
func TestApplyCatchAllKeyTypeKeepsHandSetValue(t *testing.T) {
	for _, hand := range []string{"p384", "rsa2048", "p256"} {
		cfg := map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{
			"policies": []any{map[string]any{"key_type": hand}},
		}}}}
		if owned := applyCatchAllKeyType(cfg, "", ""); owned != "" {
			t.Fatalf("%s: owned = %q", hand, owned)
		}
		if p := automationPolicies(cfg); len(p) != 1 || p[0].(map[string]any)["key_type"] != hand {
			t.Fatalf("%s: hand-set catch-all removed on default: %v", hand, p)
		}
		if owned := applyCatchAllKeyType(cfg, "rsa4096", ""); owned != "" {
			t.Fatalf("%s: took ownership of a hand-set value", hand)
		}
		if p := automationPolicies(cfg); p[0].(map[string]any)["key_type"] != hand {
			t.Fatalf("%s: hand-set value overwritten: %v", hand, p)
		}
	}
	// An admin who edits CaddyUI's value takes it over: revert leaves it.
	cfg := map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{
		"policies": []any{map[string]any{"key_type": "rsa2048"}},
	}}}}
	if owned := applyCatchAllKeyType(cfg, "", "p384"); owned != "" {
		t.Fatalf("owned = %q", owned)
	}
	if p := automationPolicies(cfg); len(p) != 1 || p[0].(map[string]any)["key_type"] != "rsa2048" {
		t.Fatalf("edited value removed: %v", p)
	}
}

// T-1023: when an admin switches the catch-all to the internal issuer, the
// marker survives, so CaddyUI can still remove its value once the issuer
// goes back to ACME.
func TestApplyCatchAllKeyTypeMarkerSurvivesInternalIssuer(t *testing.T) {
	cfg := map[string]any{}
	owned := applyCatchAllKeyType(cfg, "p384", "")
	m := automationPolicies(cfg)[0].(map[string]any)
	m["issuers"] = []any{map[string]any{"module": "internal"}}
	if owned = applyCatchAllKeyType(cfg, "", owned); owned != "p384" || m["key_type"] != "p384" {
		t.Fatalf("internal: owned %q, policy %v", owned, m)
	}
	m["issuers"] = []any{map[string]any{"module": "acme"}}
	if owned = applyCatchAllKeyType(cfg, "", owned); owned != "" || m["key_type"] != nil {
		t.Fatalf("back to acme: owned %q, policy %v", owned, m)
	}
}

// The sync push writes the catch-all key type with no other policies, and
// writes nothing when the key type is Caddy default and nothing changes.
func TestPushAutomationPoliciesKeyType(t *testing.T) {
	var posts []string
	var posted map[string]any
	live := map[string]any{"apps": map[string]any{"http": map[string]any{}, "tls": map[string]any{}}}
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/config/":
			_ = json.NewEncoder(w).Encode(live)
		case r.Method == http.MethodPost:
			posts = append(posts, r.URL.Path)
			posted = nil
			_ = json.NewDecoder(r.Body).Decode(&posted)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer admin.Close()
	cl := caddy.New(admin.URL, "", "")

	if _, err := pushAutomationPoliciesVia(cl, nil, "", "", nil); err != nil {
		t.Fatal(err)
	}
	if len(posts) != 0 {
		t.Fatalf("Caddy default with nothing to change posted %v", posts)
	}
	owned, err := pushAutomationPoliciesVia(cl, nil, "p384", "", nil)
	if err != nil || owned != "p384" {
		t.Fatalf("owned %q, err %v", owned, err)
	}
	if len(posts) != 1 || posts[0] != "/config/apps/tls/automation" {
		t.Fatalf("posts = %v", posts)
	}
	p, _ := posted["policies"].([]any)
	if len(p) != 1 || p[0].(map[string]any)["key_type"] != "p384" {
		t.Fatalf("posted automation = %v", posted)
	}
	// Reverting removes it again.
	live["apps"].(map[string]any)["tls"] = map[string]any{"automation": posted}
	if owned, err = pushAutomationPoliciesVia(cl, nil, "", owned, nil); err != nil || owned != "" {
		t.Fatalf("owned %q, err %v", owned, err)
	}
	if len(posts) != 2 {
		t.Fatalf("revert did not post: %v", posts)
	}
	if p, _ := posted["policies"].([]any); len(p) != 0 {
		t.Fatalf("revert left policies: %v", posted)
	}
	// T-1023: an admin changed CaddyUI's value by hand: nothing is posted
	// and CaddyUI gives up ownership.
	live["apps"].(map[string]any)["tls"] = map[string]any{"automation": map[string]any{"policies": []any{map[string]any{"key_type": "rsa2048"}}}}
	if owned, err = pushAutomationPoliciesVia(cl, nil, "", "p384", nil); err != nil || owned != "" {
		t.Fatalf("hand-edited: owned %q, err %v", owned, err)
	}
	if len(posts) != 2 {
		t.Fatalf("hand-edited value was posted: %v", posts)
	}
	// The TLS app is gone altogether: nothing of ours is left to own.
	delete(live["apps"].(map[string]any), "tls")
	if owned, err = pushAutomationPoliciesVia(cl, nil, "", "p384", nil); err != nil || owned != "" || len(posts) != 2 {
		t.Fatalf("no tls app: owned %q, err %v, posts %v", owned, err, posts)
	}
}

// Every key type CaddyUI offers is accepted by real Caddy on an ACME
// DNS-less subject policy, on an internal policy next to it, and on the
// catch-all. Skips without a caddy binary on PATH.
func TestCertificateKeyTypesValidateInRealCaddy(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("SKIPPED: no `caddy` binary on PATH, so `caddy validate` did not run")
	}
	for _, kt := range certificateKeyTypes {
		if kt.Value == "" {
			continue
		}
		t.Run(kt.Value, func(t *testing.T) {
			cfg := map[string]any{"admin": map[string]any{"disabled": true}, "apps": map[string]any{
				"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{
					"listen": []any{":0"},
					"routes": []any{map[string]any{"match": []any{map[string]any{"host": []any{"a.example.test", "b.example.test"}}},
						"handle": []any{map[string]any{"handler": "static_response", "body": "ok"}}}},
				}}},
				"tls": map[string]any{"automation": map[string]any{"policies": []any{map[string]any{"subjects": []any{"old.example.test"}}}}},
			}}
			policies := withACMEKeyType([]map[string]any{
				{"subjects": []any{"a.example.test"}, "issuers": []any{map[string]any{"module": "acme"}}},
			}, kt.Value)
			policies = append(policies, buildInternalTLSAutomationPolicies([]models.ProxyHost{{Enabled: true, SSLEnabled: true, InternalTLS: true, Domains: "b.example.test"}})...)
			applyAutomationPolicies(cfg, policies, nil)
			applyCatchAllKeyType(cfg, kt.Value, "")
			raw, _ := json.Marshal(cfg)
			path := filepath.Join(t.TempDir(), "caddy.json")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, "validate", "--config", path)
			cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir(), "HOME="+t.TempDir())
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("caddy validate (%s): %v\n%s\nconfig: %s", kt.Value, err, out, raw)
			}
		})
	}
	// Mutation guard: an unsupported key type must be rejected by Caddy, so
	// this test would catch a bad value reaching the config.
	bad := map[string]any{"admin": map[string]any{"disabled": true}, "apps": map[string]any{"tls": map[string]any{"automation": map[string]any{"policies": []any{map[string]any{"key_type": "rsa8192"}}}}}}
	raw, _ := json.Marshal(bad)
	path := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(path, raw, 0o600)
	cmd := exec.Command(bin, "validate", "--config", path)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir(), "HOME="+t.TempDir())
	if err := cmd.Run(); err == nil {
		t.Fatal("caddy accepted key_type rsa8192; the validate check proves nothing")
	}
}

// A default install (no Managed DNS policies, key type never chosen) makes
// no extra Caddy admin call during sync.
func TestAutomationPushNeeded(t *testing.T) {
	s := newProbeTestServer(t, "127.0.0.1:1")
	if s.automationPushNeeded(0, "", nil) {
		t.Fatal("default install should skip the automation push")
	}
	if !s.automationPushNeeded(1, "", nil) || !s.automationPushNeeded(0, "p384", nil) {
		t.Fatal("policies or a key type must push")
	}
	if err := models.SetSetting(s.DB, settingCertificateKeyTypeUsed, "1"); err != nil {
		t.Fatal(err)
	}
	if !s.automationPushNeeded(0, "", nil) {
		t.Fatal("after a key type was used, reverting must still push to clean up")
	}
}
