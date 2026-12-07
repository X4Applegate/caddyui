// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-0975 / T-0980: BuildProxyRoute wrote JSON fields Caddy does not have
// (keep_alive.probes, transport.max_conn_duration, buffer_responses, ...).
// Caddy then refused the WHOLE server config, so one such host blocked every
// sync on its server. This test sets every ProxyHost field on its own, builds
// the route for an http and an https upstream, and runs `caddy validate`, so a
// newly added field that writes an unknown key fails here instead of in prod.

// routeFieldSkip lists fields that are not route options (identity, metadata)
// or that only have meaning with a specific, validated format that a generic
// sample cannot supply. Each needs a reason.
var routeFieldSkip = map[string]string{
	"ID": "identity", "Domains": "set by the base host", "ForwardScheme": "set per case",
	"ForwardHost": "set by the base host", "ForwardPort": "set by the base host",
	"Enabled": "set by the base host",
}

// routeFieldNeeds turns on the feature a field belongs to, so the field
// actually reaches the route (a health-check option means nothing without a
// health-check URI).
var routeFieldNeeds = map[string]func(*models.ProxyHost){}

func init() {
	need := func(fn func(*models.ProxyHost), names ...string) {
		for _, n := range names {
			routeFieldNeeds[n] = fn
		}
	}
	need(func(p *models.ProxyHost) { p.HealthCheckURI = "/health" }, "HealthCheckIntervalSec", "HealthCheckTimeoutSec", "HealthCheckPort",
		"HealthCheckMethod", "HealthCheckHeaders", "HealthCheckExpectStatus", "HealthCheckExpectBody", "HealthCheckFollowRedirects",
		"HealthCheckBody", "HealthCheckContentType", "HealthCheckMaxSizeKB", "HealthCheckUserAgent", "HealthCheckQueryParams",
		"HealthCheckBasicAuth", "HealthCheckHostOverride", "HealthCheckTLSServerName", "HealthCheckTLSInsecureSkipVerify")
	need(func(p *models.ProxyHost) { p.CORSEnabled = true; p.CORSOrigins = "https://a.test" }, "CORSAllowCredentials", "CORSExposeHeaders", "CORSMaxAgeSec",
		"CORSAllowMethods", "CORSAllowHeaders", "CORSAllowPrivateNetwork")
	need(func(p *models.ProxyHost) { p.CORSEnabled = true }, "CORSOrigins")
	need(func(p *models.ProxyHost) { p.CORSOrigins = "https://a.test" }, "CORSEnabled")
	need(func(p *models.ProxyHost) { p.ExtraUpstreams = `["127.0.0.1:8081"]` }, "LBPolicy", "LBTryDurationSec", "LBTryIntervalMS", "StickySessions")
	need(func(p *models.ProxyHost) { p.ExtraUpstreams = `["127.0.0.1:8081"]`; p.LBPolicy = "random_choice" }, "LBRandomChooseCount")
	need(func(p *models.ProxyHost) { p.ExtraUpstreams = `["127.0.0.1:8081"]`; p.LBPolicy = "header" }, "LBHeaderField")
	need(func(p *models.ProxyHost) { p.ExtraUpstreams = `["127.0.0.1:8081"]`; p.StickySessions = true },
		"StickyCookieName", "LBCookiePath", "LBCookieSecret", "LBCookieHTTPOnly", "LBCookieSecure", "LBCookieSameSite", "LBCookieMaxAgeSec")
	need(func(p *models.ProxyHost) {
		p.BasicAuthEnabled = true
		p.BasicAuthUsers = routeFieldString["BasicAuthUsers"]
	}, "BasicAuthRealm")
	need(func(p *models.ProxyHost) { p.BasicAuthUsers = routeFieldString["BasicAuthUsers"] }, "BasicAuthEnabled")
	need(func(p *models.ProxyHost) { p.BasicAuthEnabled = true }, "BasicAuthUsers")
	need(func(p *models.ProxyHost) { p.ForwardAuthURL = "http://127.0.0.1:9091/auth" }, "ForwardAuthMethod",
		"ForwardAuthSkipPaths", "ForwardAuthCopyHeaders")
	need(func(p *models.ProxyHost) {
		p.ForwardAuthURL = "http://127.0.0.1:9091/auth"
		p.ForwardAuthCopyHeaders = "Remote-User"
	}, "ForwardAuthHeadersPrefix")
	need(func(p *models.ProxyHost) { p.MaintenanceMode = true }, "MaintenanceMsg", "MaintenanceStatusCode", "MaintenanceRetryAfterSec",
		"MaintenanceRedirectURL", "MaintenanceCustomHeaders", "MaintenanceAllowedIPs")
	need(func(p *models.ProxyHost) { p.SecurityHeadersEnabled = true }, "HSTSMaxAgeSec", "HSTSIncludeSubdomains", "HSTSPreload",
		"XFrameOptions", "ReferrerPolicy")
	need(func(p *models.ProxyHost) { p.CompressionEnabled = true }, "CompressionLevel", "EnableBrotli", "CompressionPreferGzip",
		"CompressionMinSizeKB", "CompressionExcludeRegexp")
	need(func(p *models.ProxyHost) { p.AddRequestID = true }, "RequestIDHeaderName", "AddRequestIDToResponse")
	need(func(p *models.ProxyHost) { p.RateLimitEvents = 10; p.RateLimitWindowSec = 60 }, "RateLimitEnabled")
	need(func(p *models.ProxyHost) { p.RateLimitEnabled = true; p.RateLimitWindowSec = 60 }, "RateLimitEvents")
	need(func(p *models.ProxyHost) { p.RateLimitEnabled = true; p.RateLimitEvents = 10 }, "RateLimitWindowSec")
	need(func(p *models.ProxyHost) { p.APIKeyHeader = "X-API-Key" }, "APIKeyValue")
	need(func(p *models.ProxyHost) { p.APIKeyValue = "k" }, "APIKeyHeader")
	need(func(p *models.ProxyHost) { p.ErrorPageHTML = "<p>e</p>" }, "ErrorPageCodes")
	need(func(p *models.ProxyHost) { p.PathMatcher = "/api" }, "StripPathPrefix", "PathMatcherType")
	need(func(p *models.ProxyHost) { p.BufferResponses = true }, "MaxBufferSizeKB")
}

// routeFieldNoRoute lists fields that, even with their feature turned on,
// never change the route JSON. A new field that does not reach the route must
// be added here with a reason, so "no effect" is a deliberate choice.
var routeFieldNoRoute = map[string]string{
	"ServerID": "metadata", "OwnerEmail": "metadata", "Tags": "metadata", "Notes": "metadata", "Color": "metadata",
	"SortOrder": "metadata", "CertificateID": "TLS app, not the route", "SSLEnabled": "TLS app", "SSLForced": "server redirect route",
	"HTTP2Support": "server protocols", "TLSMinVersion": "TLS connection policy", "ClientAuthMode": "TLS connection policy",
	"ClientAuthCAFiles": "TLS connection policy", "DNSProvider": "DNS record management", "DNSZoneID": "DNS", "DNSZoneName": "DNS",
	"DNSRecordID": "DNS", "DNSProfileID": "DNS", "DNSSkipRecord": "DNS", "CFDNSRecordID": "DNS", "CFZoneID": "DNS",
	"PBDNSRecordID": "DNS", "PBDomain": "DNS", "AdvancedConfig": "merged by the sync, not BuildProxyRoute",
	"RowVersion":    "edit counter (T-1168)",
	"DNSRecordType": "DNS record type (issue #179)", "DNSCNAMETarget": "DNS record content (issue #179)",
	"DNSManagedType": "DNS record bookkeeping (issue #179)", "DNSManagedTarget": "DNS record bookkeeping (issue #179)",
	"DNSRecordProblem": "DNS record bookkeeping (issue #179 review)",
	"DisableAccessLog": "server logs config", "NodeLocal": "placement", "InternalTLS": "TLS automation policy",
	"Expectations": "monitoring", "MonitorMode": "monitoring", "MonitorPath": "monitoring", "MonitorMethod": "monitoring",
	"MonitorExpectStatus": "monitoring", "MonitorIntervalSec": "monitoring", "MonitorTimeoutSec": "monitoring",
	"MaintenanceWindowTimezone": "time-dependent", "MaintenanceWindowStart": "time-dependent",
	"MaintenanceWindowEnd": "time-dependent", "MaintenanceWindowDays": "time-dependent",
	"ProxyRedirectRules": "importer/exporter only", "AdditionalUpstreamRules": "built by the sync",
	"StripResponseHeaders": "merged into the global list by the sync", "StripRequestHeaders": "merged by the sync",
	"UpstreamTLSClientKeyFile": "paired with UpstreamTLSClientCertFile",
	// Issue #183: the sync's CrowdSec wrapper (protectRoutesWithCrowdSec)
	// adds or leaves out the crowdsec/appsec handlers; caddy validate covers
	// them in internal/server (TestCrowdSecConfigsValidateWithBouncerCaddy).
	"CrowdSecSkip": "CrowdSec wrapper in the sync", "AppSecEnabled": "CrowdSec wrapper in the sync",
	// No Caddy equivalent (T-0975, T-0980): kept in the DB, marked "no effect" in the form.
	"UpstreamKeepaliveProbes": "no Caddy field", "UpstreamKeepaliveMaxLifetimeSec": "no Caddy field",
	"RequestBodyReadTimeoutSec": "no Caddy field", "MaxConnDurationSec": "no Caddy field",
	"DecompressResponse": "no Caddy field", "GRPCWebEnabled": "no Caddy module", "UpstreamResolveTimeoutSec": "no Caddy field",
	"UpstreamTLSEarlyData": "no Caddy field", "UpstreamTLSMinVersion": "no Caddy field", "UpstreamTLSMaxVersion": "no Caddy field",
	"UpstreamTLSPins": "no Caddy field", "UpstreamTLSCipherSuites": "no Caddy field", "UpstreamTLSALPN": "no Caddy field",
	"LBRetryOn":    "no Caddy field",
	"LBCookiePath": "no Caddy field", "LBCookieHTTPOnly": "no Caddy field", "LBCookieSecure": "no Caddy field",
	"LBCookieSameSite": "no Caddy field", "HealthCheckTLSServerName": "no Caddy field",
	"HealthCheckTLSInsecureSkipVerify": "no Caddy field", "RetryStatusCodes": "no Caddy field", "EnableBrotli": "no Caddy module",
}

// routeFieldString gives a valid sample for string fields whose format Caddy
// checks. Fields not listed get routeFieldDefaultString.
// The certificate-file samples are filled in by the test (see writeTestCert).
var routeFieldString = map[string]string{
	"AccessList":     "10.0.0.0/8",
	"BasicAuthUsers": `[{"user":"a","hash":"$2a$10$abcdefghijklmnopqrstuuJ0rD8m6JQzHqgk8ZpWzB1y1Yw5b9V1C"}]`,
	"ExtraUpstreams": `["127.0.0.1:8081"]`, "CustomReqHeaders": `{"X-A":"1"}`, "CustomRespHeaders": `{"X-A":"1"}`,
	"URLRewrites": `[{"type":"strip_prefix","from":"/api","to":""}]`, "HealthCheckHeaders": `{"X-A":"1"}`,
	"LBPolicy": "least_conn", "ProxyProtocol": "v2", "TrailingSlashRedirect": "add", "WWWRedirect": "to_www",
	"PathMatcherType": "exact", "ReqHeaderReplace": "X-A|a|b", "RespHeaderReplace": "X-A|a|b",
	"ReqHeaderRename": "X-A:X-B", "MaintenanceCustomHeaders": "X-A: 1", "MaintenanceAllowedIPs": "10.0.0.0/8",
	"ForwardAuthMethod": "POST", "ForwardAuthSkipPaths": "/public", "ForwardAuthCopyHeaders": "Remote-User",
	"CORSOrigins": "https://a.test", "CORSAllowMethods": "GET", "CORSAllowHeaders": "X-A", "CORSExposeHeaders": "X-A",
	"ErrorPageCodes": "502", "HealthCheckMethod": "HEAD", "HealthCheckBasicAuth": "u:p", "HealthCheckQueryParams": "a=1",
	"HealthCheckBody": "ok", "HealthCheckExpectBody": "ok", "HealthCheckHostOverride": "h.test", "HealthCheckUserAgent": "probe",
	"HealthCheckTLSServerName": "h.test", "HealthCheckContentType": "text/plain", "CompressionExcludeRegexp": `\\.png$`,
	"LBCookiePath": "/", "LBCookieSecret": "s", "LBCookieSameSite": "lax", "LBHeaderField": "X-A",
	"APIKeyHeader": "X-API-Key", "APIKeyValue": "k", "XFrameOptions": "DENY", "ReferrerPolicy": "no-referrer",
	"RequestIDHeaderName": "X-Req", "ForwardAuthHeadersPrefix": "X-Auth-", "MaintenanceRedirectURL": "https://example.test/m", "RetryStatusCodes": "502",
	"StickyCookieName": "lb", "BasicAuthRealm": "r", "MaintenanceMsg": "m", "IPBlocklist": "10.0.0.0/8", "TrustedProxies": "10.0.0.0/8",
	"BlockedAgents": "badbot", "BlockUARegexp": "badbot", "BlockRefererRegexp": `spam\.example`,
	"BlockQueryParamRegexp": "^evil", "DenyRequestContentType": "application/xml",
	"ErrorPageHTML": "<p>error</p>", "ErrorRedirectURL": "https://example.test/error",
	"HTTP2PushPaths": "/app.css", "LBRetryOn": "5xx", "UpstreamHTTPVersions": "1.1",
	"UpstreamLocalAddr": "127.0.0.1", "UpstreamTLSALPN": "h2",
	"UpstreamTLSCipherSuites": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"UpstreamTLSCurves":       "x25519", "UpstreamTLSMinVersion": "1.2", "UpstreamTLSMaxVersion": "1.3",
	"UpstreamTLSRenegotiation": "never", "AddReqQueryParams": "version=2",
	"UpstreamTLSPins": "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
}

// writeTestCert writes a self-signed cert+key and points the TLS file
// samples at them, since Caddy loads those files during validate.
func writeTestCert(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rf.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	cf, kf := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(cf, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	routeFieldString["UpstreamTLSCAPEMFile"] = cf
	routeFieldString["UpstreamTLSCAPEMInline"] = string(certPEM)
	routeFieldString["UpstreamTLSClientCertFile"] = cf
	routeFieldString["UpstreamTLSClientKeyFile"] = kf
}

// routeFieldInt gives samples for int fields where 5 is not a valid value.
var routeFieldInt = map[string]int{"MaintenanceStatusCode": 502, "HealthCheckTimeoutSec": 7, "HealthCheckExpectStatus": 200}

const routeFieldDefaultString = "x"

func sampleRouteValue(f reflect.StructField) (reflect.Value, bool) {
	switch f.Type.Kind() {
	case reflect.Bool:
		return reflect.ValueOf(true), true
	case reflect.Int, reflect.Int64, reflect.Int32:
		n, ok := routeFieldInt[f.Name]
		if !ok {
			n = 5
		}
		return reflect.ValueOf(n).Convert(f.Type), true
	case reflect.Float64:
		return reflect.ValueOf(0.5), true
	case reflect.String:
		v, ok := routeFieldString[f.Name]
		if !ok {
			v = routeFieldDefaultString
		}
		return reflect.ValueOf(v), true
	}
	return reflect.Value{}, false
}

func TestEveryRouteFieldValidatesInCaddy(t *testing.T) {
	bin := imageCaddy(t)
	dir := t.TempDir()
	writeTestCert(t, dir)
	typ := reflect.TypeOf(models.ProxyHost{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() || routeFieldSkip[f.Name] != "" {
			continue
		}
		// A client cert needs its key; set the pair together.
		if f.Name == "UpstreamTLSClientKeyFile" {
			continue
		}
		sample, ok := sampleRouteValue(f)
		if !ok {
			continue
		}
		for _, scheme := range []string{"http", "https"} {
			f, scheme := f, scheme
			t.Run(scheme+"/"+f.Name, func(t *testing.T) {
				t.Parallel()
				p := routeFieldHost(scheme, f.Name)
				reflect.ValueOf(&p).Elem().FieldByName(f.Name).Set(sample)
				if f.Name == "UpstreamTLSClientCertFile" {
					p.UpstreamTLSClientKeyFile = routeFieldString["UpstreamTLSClientKeyFile"]
				}
				route := BuildProxyRoute(p, nil)
				cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
					"s": map[string]any{"listen": []any{":18098"}, "routes": []any{route}}}}}}
				b, _ := json.Marshal(cfg)
				fn := filepath.Join(dir, fmt.Sprintf("%s-%s.json", scheme, f.Name))
				if err := os.WriteFile(fn, b, 0o644); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(bin, "validate", "--config", fn).CombinedOutput(); err != nil {
					lines := strings.Split(strings.TrimSpace(string(out)), "\n")
					msg := lines[len(lines)-1]
					if len(msg) > 260 {
						msg = "…" + msg[len(msg)-260:]
					}
					t.Fatalf("%s=%v: caddy validate failed: %s\nroute: %s", f.Name, sample, msg, b)
				}
			})
		}
	}
}

func routeFieldHost(scheme, field string) models.ProxyHost {
	p := models.ProxyHost{ID: 1, Domains: "rf.example.test", ForwardScheme: scheme, ForwardHost: "127.0.0.1", ForwardPort: 8080, Enabled: true}
	if fn := routeFieldNeeds[field]; fn != nil {
		fn(&p)
	}
	return p
}

// Every field either changes the route (so the validate test above really
// exercises it) or is listed in routeFieldNoRoute with a reason. Runs without
// a caddy binary.
func TestEveryRouteFieldReachesRouteOrIsListed(t *testing.T) {
	writeTestCert(t, t.TempDir())
	typ := reflect.TypeOf(models.ProxyHost{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() || routeFieldSkip[f.Name] != "" {
			continue
		}
		sample, ok := sampleRouteValue(f)
		if !ok {
			continue
		}
		reached := false
		for _, scheme := range []string{"http", "https"} {
			p := routeFieldHost(scheme, f.Name)
			before, _ := json.Marshal(BuildProxyRoute(p, nil))
			reflect.ValueOf(&p).Elem().Field(i).Set(sample)
			if f.Name == "UpstreamTLSClientCertFile" {
				p.UpstreamTLSClientKeyFile = routeFieldString["UpstreamTLSClientKeyFile"]
			}
			after, _ := json.Marshal(BuildProxyRoute(p, nil))
			if string(before) != string(after) {
				reached = true
			}
		}
		_, listed := routeFieldNoRoute[f.Name]
		switch {
		case !reached && !listed:
			t.Errorf("%s=%v does not change the route: give it a sample/needs entry so `caddy validate` covers it, or list it in routeFieldNoRoute with a reason", f.Name, sample)
		case reached && listed:
			t.Errorf("%s is listed in routeFieldNoRoute but changes the route; remove it from the list", f.Name)
		}
	}
}
