// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #209: proxy host defaults. See proxy_defaults.go.

// --- HTML form helpers ---------------------------------------------------------

// formControl is one named control of a rendered form, as a browser sees it.
type formControl struct {
	tag, name, typ, value string
	checked               bool
	options               []string // <select>: every option value
	selected              []string // <select>: the options a browser submits
}

// renderedFormControls returns the named controls of the form with id formID.
func renderedFormControls(t *testing.T, page, formID string) []formControl {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	attr := func(n *html.Node, k string) (string, bool) {
		for _, a := range n.Attr {
			if a.Key == k {
				return a.Val, true
			}
		}
		return "", false
	}
	var form *html.Node
	var find func(*html.Node)
	find = func(n *html.Node) {
		if form != nil {
			return
		}
		if n.Type == html.ElementNode && n.Data == "form" {
			if id, _ := attr(n, "id"); id == formID {
				form = n
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			find(c)
		}
	}
	find(doc)
	if form == nil {
		t.Fatalf("form #%s not found in the page", formID)
	}
	text := func(n *html.Node) string {
		var b strings.Builder
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.TextNode {
				b.WriteString(c.Data)
			}
		}
		return b.String()
	}
	var out []formControl
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "template" {
				return
			}
			name, hasName := attr(n, "name")
			_, disabled := attr(n, "disabled")
			if hasName && name != "" && !disabled {
				switch n.Data {
				case "input":
					typ, _ := attr(n, "type")
					typ = strings.ToLower(typ)
					if typ == "" {
						typ = "text"
					}
					if typ == "submit" || typ == "button" || typ == "reset" || typ == "image" || typ == "file" {
						break
					}
					v, hasV := attr(n, "value")
					if !hasV && (typ == "checkbox" || typ == "radio") {
						v = "on"
					}
					_, checked := attr(n, "checked")
					out = append(out, formControl{tag: "input", name: name, typ: typ, value: v, checked: checked})
				case "textarea":
					out = append(out, formControl{tag: "textarea", name: name, typ: "textarea", value: text(n)})
				case "select":
					c := formControl{tag: "select", name: name, typ: "select"}
					var first string
					hasFirst := false
					for o := n.FirstChild; o != nil; o = o.NextSibling {
						if o.Type != html.ElementNode || o.Data != "option" {
							continue
						}
						v, ok := attr(o, "value")
						if !ok {
							v = strings.TrimSpace(text(o))
						}
						c.options = append(c.options, v)
						if !hasFirst {
							first, hasFirst = v, true
						}
						if _, sel := attr(o, "selected"); sel {
							c.selected = append(c.selected, v)
						}
					}
					if _, multi := attr(n, "multiple"); !multi && len(c.selected) > 1 {
						c.selected = c.selected[len(c.selected)-1:]
					}
					if _, multi := attr(n, "multiple"); !multi && len(c.selected) == 0 && hasFirst {
						c.selected = []string{first}
					}
					out = append(out, c)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	return out
}

// submission is what a browser posts for controls.
func submission(controls []formControl) url.Values {
	v := url.Values{}
	for _, c := range controls {
		switch {
		case c.typ == "checkbox" || c.typ == "radio":
			if c.checked {
				v.Add(c.name, c.value)
			}
		case c.tag == "select":
			for _, s := range c.selected {
				v.Add(c.name, s)
			}
		default:
			v.Add(c.name, c.value)
		}
	}
	return v
}

func controlNamed(controls []formControl, name string) *formControl {
	for i := range controls {
		if controls[i].name == name {
			return &controls[i]
		}
	}
	return nil
}

// withValues returns base with each key of set replaced.
func withValues(base url.Values, set url.Values) url.Values {
	out := url.Values{}
	for k, v := range base {
		out[k] = append([]string(nil), v...)
	}
	for k, v := range set {
		out[k] = v
	}
	return out
}

func (e *secEnv) defaultsPage(t *testing.T) string {
	t.Helper()
	rec := e.do(t, "admin", http.MethodGet, "/proxy-hosts/defaults", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /proxy-hosts/defaults: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func (e *secEnv) saveDefaults(t *testing.T, form url.Values) {
	t.Helper()
	rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts/defaults", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /proxy-hosts/defaults: %d %s", rec.Code, rec.Body.String())
	}
}

// setDefaults saves the untouched defaults form with set applied on top.
func (e *secEnv) setDefaults(t *testing.T, set url.Values) {
	t.Helper()
	base := submission(renderedFormControls(t, e.defaultsPage(t), "proxy-host-form"))
	e.saveDefaults(t, withValues(base, set))
}

// --- field classification --------------------------------------------------

// proxyDefaultableFieldsPinned is every ProxyHost field that can be a
// default, in struct order. A field added to ProxyHost later is a default
// unless proxyDefaultsExcluded lists it, so it fails
// TestProxyDefaultsFieldClassification until it is listed in one place or
// the other: either here (it is a setting every new host may start with) or
// in proxyDefaultsExcluded (identity, placement, state, a credential, a
// label or raw configuration).
var proxyDefaultableFieldsPinned = []string{
	"WebsocketSupport", "BlockCommonExploits", "SSLEnabled", "SSLForced", "HTTP2Support", "AccessList",
	"CompressionEnabled", "SecurityHeadersEnabled", "TLSMinVersion", "CustomReqHeaders", "CustomRespHeaders",
	"URLRewrites", "MaxRequestBodyMB", "StickySessions", "UpstreamTimeoutSec", "CORSEnabled", "CORSOrigins",
	"HealthCheckURI", "HealthCheckIntervalSec", "HealthCheckMethod", "KeepaliveConns", "DisableAccessLog", "AddRequestID",
	"StripRespHeaders", "BlockedAgents", "ResponseCacheControl", "HSTSPreload", "MaxConnsPerHost",
	"HealthCheckTimeoutSec", "UpstreamRetries", "ForceHTTP1", "ErrorPageHTML", "IPBlocklist", "LBPolicy", "ProxyProtocol",
	"RobotsTxt", "PassiveFailDurationSec", "PassiveMaxFails", "HSTSMaxAgeSec", "CSPHeader", "H2CEnabled",
	"HealthCheckHeaders", "FlushImmediate", "BufferResponses", "TrustedProxies", "ReadTimeoutSec", "DenyDotfiles",
	"RequestBuffersKB", "CORSAllowCredentials", "CORSExposeHeaders", "SSLVerifyUpstream", "DialTimeoutSec",
	"BlockEmptyUserAgent", "ErrorRedirectURL", "PermissionsPolicy", "XFrameOptions", "ReferrerPolicy",
	"HSTSIncludeSubdomains", "CSPReportOnly", "KeepaliveIdleTimeoutSec", "HealthCheckExpectStatus",
	"HealthCheckExpectBody", "HealthCheckFollowRedirects", "StickyCookieName", "LBTryDurationSec", "LBTryIntervalMS",
	"CompressionMinSizeKB", "ForwardClientIP", "CORSMaxAgeSec", "CORSAllowMethods", "CORSAllowHeaders",
	"RetryStatusCodes", "WriteTimeoutSec", "UpstreamTLSMinVersion", "ForwardProxyURL", "BlockedMethods", "ForwardAuthURL",
	"ForwardAuthCopyHeaders", "StripQueryString", "DeleteQueryParams", "RequestBodyReadTimeoutSec",
	"ResponseHeaderTimeoutSec", "MaxConnDurationSec", "DecompressResponse", "WWWRedirect", "StripReqHeaders",
	"UpstreamPathPrefix", "CompressionLevel", "CompressionPreferGzip", "AllowedMethods", "UpstreamMaxRespHeaderKB",
	"RequestIDHeaderName", "LBCookiePath", "PassiveUnhealthyLatencyMS", "TLSHandshakeTimeoutSec",
	"ExpectContinueTimeoutSec", "ResponseBuffersKB", "UpstreamMaxIdleConns", "UpstreamKeepAliveProbeIntervalSec",
	"ForwardAuthMethod", "GRPCWebEnabled", "ForwardAuthHeadersPrefix", "HealthCheckMaxSizeKB", "StripPathSuffix",
	"AddReqQueryParams", "ErrorPageCodes", "UpstreamTLSCAPEMFile", "KeepaliveDisabled", "TrailingSlashRedirect",
	"DialFallbackDelayMS", "UpstreamNetwork", "DNSResolver", "CORSAllowPrivateNetwork", "RobotsTxtDisallowAll",
	"UpstreamResolveTimeoutSec", "UpstreamReadBufferSizeKB", "UpstreamWriteBufferSizeKB", "ReqHeaderReplace",
	"RespHeaderReplace", "UpstreamHTTPVersions", "HealthCheckBody", "AddCanonicalLinkHeader", "BlockUARegexp",
	"SecurityTxtBody", "ServerHeaderValue", "XRobotsTag", "AddForwardedHeader", "PassiveUnhealthyStatusCodes",
	"HealthCheckContentType", "UpstreamTLSClientCertFile", "UpstreamTLSClientKeyFile", "BlockPrivateIPs", "EnableBrotli",
	"VaryHeader", "StripETag", "HTTP2PushPaths", "DenyContentTypes", "UpstreamLocalAddr", "UpstreamTLSRenegotiation",
	"UpstreamTLSCurves", "UpstreamTLSMaxVersion", "UpstreamTLSPins", "LBHeaderField", "DenyExtensions",
	"InjectRequestTimestamp", "AddRespCookies", "StripAcceptEncoding", "AddUpstreamTimingHeader", "StripServerHeader",
	"BlockRefererRegexp", "AddContentTypeNosniff", "StripAuthorizationHeader", "RealIPFromHeader", "AddXForwardedPort",
	"LBRetryOn", "MaxBufferSizeKB", "UpstreamKeepaliveProbes", "UpstreamFlushIntervalMS", "AddXForwardedHost",
	"UpstreamTLSCipherSuites", "AddCacheControlNoStore", "DenyRefererEmpty", "LBCookieHTTPOnly", "LBCookieSecure",
	"LBCookieSameSite", "UpstreamTLSEarlyData", "AddViaHeader", "ReqHeaderRename", "AddExpectCTHeader",
	"ForceUpstreamEncoding", "PassiveUnhealthyCount", "StripXPoweredBy", "AddTimingAllowOrigin", "LBCookieMaxAgeSec",
	"CrossOriginOpenerPolicy", "CrossOriginResourcePolicy", "CrossOriginEmbedderPolicy", "DenyRequestContentType",
	"CompressionExcludeRegexp", "AddCacheControlPublic", "AddXRequestStart", "LBRandomChooseCount", "AddXForwardedScheme",
	"ResponseCacheTTLSec", "AddLinkPreload", "DenyPathRegexp", "AddRequestIDToResponse", "HealthCheckTLSServerName",
	"AddXRealIP", "StripIncomingXForwardedFor", "HealthCheckTLSInsecureSkipVerify", "AddCORSVaryHeader",
	"UpstreamTLSALPN", "AddXPoweredBy", "BlockQueryParams", "AddDocumentPolicy", "UpstreamKeepaliveMaxLifetimeSec",
	"AddOriginHeader", "UpstreamTLSCAPEMInline", "AddServerTimingHeader", "AddClearSiteData", "AddXDNSPrefetchControl",
	"AddAcceptRanges", "AddContentDisposition", "UpstreamTLSServerNameFromHost", "AddXPermittedCrossDomainPolicies",
	"StripResponseHeaders", "AddReportTo", "AddNELHeader", "BlockHTTPMethods", "AddServiceWorkerAllowed", "AddAcceptCH",
	"AddAltSvc", "AddContentLanguage", "AddCriticalCH", "AddXDownloadOptions", "DenyUserAgentRegexp", "AddPragmaNoCache",
	"HealthCheckUserAgent", "AddXRequestPath", "AddXClacksOverhead", "AddXUACompatible", "ForwardAuthSkipPaths",
	"AddAgeZero", "AddSurrogateControl", "AddWarningHeader", "AddXRequestMethod", "AddXRequestQuery", "AddXForwardedUser",
	"AddXRealScheme", "AddOriginAgentCluster", "AddXForwardedGroups", "AddXForwardedEmail", "AddXForwardedRoles",
	"BlockQueryParamRegexp", "AddXRequestReferer", "AddXRequestOrigin", "AddXForwardedURI", "AddXNoArchive",
	"AddXRequestHostname", "AddXXSSProtectionDisabled", "AddXRequestRemotePort", "AddXRequestProtocol", "AddSaveDataVary",
	"AddXEnvironment", "AddXTraceID", "HealthCheckQueryParams", "AddXSessionID", "AddXResponseTraceID",
	"AddXRequestLocalAddr", "AddXRequestLocalPort", "AddXRequestPathInfo", "AddXAuthenticatedUser", "BlockPathExtensions",
	"AddLinkModulePreload", "AddXRemoteUser", "AddXForwardedPath", "AddXGeoCountryCode", "AddXRequestPriority",
	"AddXRealSSLProtocol", "AddXRealSSLCipher", "AddXCacheStatus", "DenyRefererRegexp", "AddXRequestUserAgent",
	"AddReportingEndpoints", "AddXRequestByteCount", "AddXRequestReceivedAt", "StripRequestHeaders",
	"AddXForwardedMethod", "AddXRequestOriginalHost", "AddXRequestDNT", "AddXGeoRegion", "AddXRequestSecure",
	"AddXRequestQueryCount", "AddXRequestIDHeaderResponse", "AddXRobotsNoindexQuick", "BlockBotUserAgents",
	"BlockAdminPaths", "AddLinkDNSPrefetch", "AddLinkPreconnect", "AddXCSPDisabled", "AddXRequestMethodOverride",
	"DisableUpstreamCompression", "MonitorMode", "MonitorPath", "MonitorMethod", "MonitorExpectStatus",
	"MonitorIntervalSec", "MonitorTimeoutSec", "InternalTLS", "RateLimitEnabled", "RateLimitEvents", "RateLimitWindowSec",
	"ClientAuthMode", "ClientAuthCAFiles", "AppSecEnabled",
}

// proxyDefaultsSuspiciousName reports whether a field name looks like a
// credential, placement, owner or state field.
func proxyDefaultsSuspiciousName(name string) bool {
	if proxyDefaultsNotCredentials[name] {
		return false
	}
	lower := strings.ToLower(name)
	for _, w := range []string{"secret", "password", "passw", "token", "cred", "privatekey", "basicauth", "apikey", "owner", "maintenance"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return strings.HasPrefix(lower, "dns") && name != "DNSResolver"
}

// proxyDefaultsNotCredentials are default-able fields whose names match
// proxyDefaultsSuspiciousName but are not secrets.
var proxyDefaultsNotCredentials = map[string]bool{
	"CORSAllowCredentials": true, // the Access-Control-Allow-Credentials flag
}

func TestProxyDefaultsSuspiciousName(t *testing.T) {
	for _, name := range []string{"UpstreamToken", "OIDCCredentials", "AdminPassword", "BackendPasswd", "TLSPrivateKeyPEM", "LBCookieSecret", "APIKeyValue", "OwnerID", "DNSZoneID", "MaintenanceMode"} {
		if !proxyDefaultsSuspiciousName(name) {
			t.Errorf("%s is not flagged", name)
		}
	}
	for _, name := range []string{"CORSAllowCredentials", "DNSResolver", "HSTSMaxAgeSec", "UpstreamTLSClientKeyFile"} {
		if proxyDefaultsSuspiciousName(name) {
			t.Errorf("%s is flagged", name)
		}
	}
}

// Every ProxyHost field is either a possible default or excluded with a
// reason; credentials and the fields that name one host are never defaults.
func TestProxyDefaultsFieldClassification(t *testing.T) {
	var got []string
	for _, f := range proxyDefaultFields() {
		got = append(got, f.Name)
	}
	if !reflect.DeepEqual(got, proxyDefaultableFieldsPinned) {
		pinned := map[string]bool{}
		for _, n := range proxyDefaultableFieldsPinned {
			pinned[n] = true
		}
		have := map[string]bool{}
		for _, n := range got {
			have[n] = true
			if !pinned[n] {
				t.Errorf("ProxyHost field %s can be a default but is not classified: add it to proxyDefaultableFieldsPinned if every new host may start with it, or to proxyDefaultsExcluded", n)
			}
		}
		for _, n := range proxyDefaultableFieldsPinned {
			if !have[n] {
				t.Errorf("proxyDefaultableFieldsPinned lists %s, which is no longer a possible default", n)
			}
		}
		if !t.Failed() {
			t.Errorf("possible defaults are in a different order than proxyDefaultableFieldsPinned")
		}
	}
	typ := reflect.TypeOf(models.ProxyHost{})
	have := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		have[f.Name] = true
		_, excluded := proxyDefaultsExcluded[f.Name]
		_, defaultable := proxyDefaultFieldByName(f.Name)
		if excluded == defaultable {
			t.Errorf("field %s: excluded=%v defaultable=%v; every field must be exactly one", f.Name, excluded, defaultable)
		}
		if defaultable && proxyDefaultsSuspiciousName(f.Name) {
			t.Errorf("field %s looks like a credential, placement or state field but is a possible default", f.Name)
		}
	}
	for name := range proxyDefaultsExcluded {
		if !have[name] {
			t.Errorf("proxyDefaultsExcluded lists %s, which ProxyHost no longer has", name)
		}
	}
	for _, name := range []string{"SecurityHeadersEnabled", "HSTSPreload", "HSTSIncludeSubdomains", "HSTSMaxAgeSec", "RobotsTxt", "RobotsTxtDisallowAll",
		"XRobotsTag", "BlockBotUserAgents", "CompressionEnabled", "SSLForced", "SSLEnabled", "HTTP2Support", "UpstreamTimeoutSec", "RequestBuffersKB",
		"ResponseBuffersKB", "AccessList", "IPBlocklist", "RateLimitEnabled", "CustomRespHeaders", "ForwardAuthURL", "TLSMinVersion"} {
		if _, ok := proxyDefaultFieldByName(name); !ok {
			t.Errorf("%s should be a possible default", name)
		}
	}
	for _, name := range []string{"Domains", "ForwardHost", "ForwardPort", "ForwardScheme", "ExtraUpstreams", "CertificateID", "OwnerID", "ServerID",
		"BasicAuthEnabled", "BasicAuthUsers", "APIKeyValue", "HTTPBasicAuthUpstream", "LBCookieSecret", "Enabled", "MaintenanceMode", "AdvancedConfig", "Notes"} {
		if _, ok := proxyDefaultFieldByName(name); ok {
			t.Errorf("%s must never be a default", name)
		}
	}
}

func TestProxyFieldLabel(t *testing.T) {
	for name, want := range map[string]string{
		"HSTSMaxAgeSec":          "HSTS max age (s)",
		"AddXForwardedHost":      "Add X forwarded host",
		"H2CEnabled":             "H2C enabled",
		"HTTP2Support":           "HTTP2 support",
		"RobotsTxtDisallowAll":   "Robots txt disallow all",
		"RequestBuffersKB":       "Request buffers (KB)",
		"LBTryIntervalMS":        "LB try interval (ms)",
		"LBCookieHTTPOnly":       "LB cookie HTTP only",
		"UpstreamTLSCAPEMInline": "Upstream TLS CA PEM (inline)",
	} {
		if got := proxyFieldLabel(name); got != want {
			t.Errorf("proxyFieldLabel(%s) = %q, want %q", name, got, want)
		}
	}
}

// --- the defaults form ---------------------------------------------------------

// The defaults page saved untouched stores nothing: what a browser submits
// for the rendered form parses to exactly proxyDefaultsBaseline. Without this
// an unchanged save would turn parser fill-ins into "defaults" that the bulk
// apply would then push onto every host.
func TestProxyDefaultsBaselineMatchesTheRenderedForm(t *testing.T) {
	e := newSecEnv(t)
	page := e.defaultsPage(t)
	controls := renderedFormControls(t, page, "proxy-host-form")
	sub := submission(controls)
	sub.Set("forward_port", "0")
	r := &http.Request{Method: http.MethodPost, URL: &url.URL{}, Form: sub, PostForm: sub, Header: http.Header{}}
	p, err := parseProxyHostForm(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := proxyDefaultsFromHost(p); len(got) != 0 {
		t.Fatalf("the untouched defaults form parses to defaults %v; proxyDefaultsBaselineForm is out of step with the template", got)
	}
	// And through the handler.
	e.saveDefaults(t, submission(controls))
	if d := loadProxyDefaults(e.db); !d.Empty() {
		t.Fatalf("saving the untouched defaults page stored %v", d.Values)
	}
	if raw, _ := models.GetSetting(e.db, settingProxyHostDefaults); raw != "" {
		t.Fatalf("an empty set of defaults should remove the row, got %q", raw)
	}
}

// What names one host, credentials, state and labels are not on the
// defaults form, and every control that is on it changes a stored default
// (a control the save ignored would mislead the administrator).
func TestProxyDefaultsFormShowsOnlyDefaultableFields(t *testing.T) {
	e := newSecEnv(t)
	page := e.defaultsPage(t)
	controls := renderedFormControls(t, page, "proxy-host-form")
	if len(controls) < 150 {
		t.Fatalf("only %d controls on the defaults form; the form scan is broken", len(controls))
	}
	for _, name := range []string{"domains", "forward_scheme", "forward_host", "forward_port", "enabled", "certificate_id", "middleware_profile_id",
		"dns_provider", "dns_zone_id", "maintenance_mode", "maintenance_msg", "maintenance_status_code", "maintenance_window_start", "maintenance_window_days",
		"lb_cookie_secret", "health_check_port", "health_check_host_override", "health_check_basic_auth", "api_key_header", "api_key_value",
		"http_basic_auth_upstream", "expectations_json", "additional_upstream_rules", "proxy_redirect_rules", "force_canonical_host", "upstream_sni",
		"upstream_host_override", "extra_upstream", "basicauth_enabled", "basicauth_realm", "basicauth_user", "node_local", "deploy_to", "owner_id",
		"path_matcher", "path_matcher_type", "strip_path_prefix", "tags", "notes", "color", "sort_order", "advanced_config", "guided"} {
		if controlNamed(controls, name) != nil {
			t.Errorf("the defaults form has a %q control, which is not a default", name)
		}
	}
	for _, want := range []string{`action="/proxy-hosts/defaults"`, "data-proxy-defaults-empty", "Save defaults",
		"forward proxy URL (user:pass@)", "forward auth URL", "health check headers"} {
		if !strings.Contains(page, want) {
			t.Errorf("defaults page lacks %s", want)
		}
	}

	base := submission(controls)
	parse := func(v url.Values) map[string]any {
		v = withValues(v, url.Values{"forward_port": {"0"}})
		r := &http.Request{Method: http.MethodPost, URL: &url.URL{}, Form: v, PostForm: v, Header: http.Header{}}
		p, err := parseProxyHostForm(r)
		if err != nil {
			return nil
		}
		return proxyDefaultsFromHost(p)
	}
	candidates := []string{"7", "x", "/x", "x.example.com", "10.0.0.0/8", "a=b", "X-Test", "https://x.example.com/", "GET", "1.3", "12:30", "x,y"}
	// A control that only counts with another one set is tried with it.
	dependsOn := map[string]url.Values{
		"client_auth_ca_files": {"client_auth_mode": {"require"}},
	}
	seen := map[string]bool{}
	for _, c := range controls {
		key := c.name + "\x00" + c.typ
		// The default middleware profile (T-1162) is not a ProxyHost
		// field; TestProxyDefaultProfileSavedAndValidated covers it.
		if seen[key] || c.typ == "hidden" || c.name == "default_middleware_profile_id" {
			continue
		}
		seen[key] = true
		base := withValues(base, dependsOn[c.name])
		baseDefaults := parse(base)
		var mutations []url.Values
		switch {
		case c.typ == "checkbox":
			m := withValues(base, nil)
			if c.checked {
				m.Del(c.name)
			} else {
				m.Set(c.name, c.value)
			}
			mutations = append(mutations, m)
		case c.typ == "radio" || c.tag == "select":
			var opts []string
			if c.tag == "select" {
				opts = c.options
			} else {
				for _, o := range controls {
					if o.name == c.name {
						opts = append(opts, o.value)
					}
				}
			}
			for _, o := range opts {
				mutations = append(mutations, withValues(base, url.Values{c.name: {o}}))
			}
		default:
			for _, cand := range candidates {
				mutations = append(mutations, withValues(base, url.Values{c.name: {cand}}))
			}
		}
		changed := false
		for _, m := range mutations {
			if got := parse(m); got != nil && !reflect.DeepEqual(got, baseDefaults) {
				changed = true
				break
			}
		}
		if !changed {
			t.Errorf("changing the %s %q on the defaults form stores no default", c.typ, c.name)
		}
	}
}

// Saving and loading defaults returns exactly what was set; the page shows
// them and saving it again unchanged keeps them; fields that are not
// defaults are ignored even when a crafted request sends them.
func TestProxyDefaultsRoundTrip(t *testing.T) {
	e := newSecEnv(t)
	e.setDefaults(t, url.Values{
		"security_headers_enabled": {"on"},
		"hsts_preload":             {"on"},
		"hsts_include_subdomains":  {"on"},
		"hsts_max_age_sec":         {"63072000"},
		"robots_txt_disallow_all":  {"on"},
		"robots_txt":               {"User-agent: *\nDisallow: /private"},
		"compression_enabled":      {"on"},
		"upstream_timeout_sec":     {"30"},
		"access_list":              {"10.0.0.0/8"},
		"ssl_forced":               nil, // Force SSL off
		// Not defaults: ignored.
		"domains":           {"evil.example.test"},
		"forward_host":      {"10.9.9.9"},
		"api_key_value":     {"secret-value"},
		"basicauth_enabled": {"on"},
		"advanced_config":   {"respond 200"},
		"owner_id":          {"2"},
		"maintenance_mode":  {"on"},
		"tags":              {"x"},
	})
	want := map[string]any{
		"SecurityHeadersEnabled": true,
		"HSTSPreload":            true,
		"HSTSIncludeSubdomains":  true,
		"HSTSMaxAgeSec":          int64(63072000),
		"RobotsTxtDisallowAll":   true,
		"RobotsTxt":              "User-agent: *\nDisallow: /private",
		"CompressionEnabled":     true,
		"UpstreamTimeoutSec":     int64(30),
		"AccessList":             "10.0.0.0/8",
		"SSLForced":              false,
	}
	d := loadProxyDefaults(e.db)
	if !reflect.DeepEqual(d.Values, want) {
		t.Fatalf("stored defaults = %#v\nwant %#v", d.Values, want)
	}
	if d.Version != proxyDefaultsSchemaVersion || d.UpdatedBy != "admin@t" || d.UpdatedAt == "" || len(d.Ignored) != 0 {
		t.Errorf("doc metadata: %+v", d)
	}
	raw, _ := models.GetSetting(e.db, settingProxyHostDefaults)
	for _, leaked := range []string{"evil.example.test", "10.9.9.9", "secret-value", "respond 200"} {
		if strings.Contains(raw, leaked) {
			t.Errorf("stored document carries %q: %s", leaked, raw)
		}
	}

	page := e.defaultsPage(t)
	controls := renderedFormControls(t, page, "proxy-host-form")
	if c := controlNamed(controls, "hsts_max_age_sec"); c == nil || c.value != "63072000" {
		t.Errorf("hsts_max_age_sec control = %+v", c)
	}
	if c := controlNamed(controls, "security_headers_enabled"); c == nil || !c.checked {
		t.Errorf("security_headers_enabled control = %+v", c)
	}
	if c := controlNamed(controls, "ssl_forced"); c == nil || c.checked {
		t.Errorf("ssl_forced should be unchecked: %+v", c)
	}
	if c := controlNamed(controls, "robots_txt"); c == nil || c.value != "User-agent: *\nDisallow: /private" {
		t.Errorf("robots_txt control = %+v", c)
	}
	for _, label := range []string{"Security headers enabled", "HSTS max age (s)", "Upstream timeout (s)", "63072000", "data-proxy-defaults-list", "Clear all defaults"} {
		if !strings.Contains(page, label) {
			t.Errorf("defaults page lacks %q", label)
		}
	}
	e.saveDefaults(t, submission(controls))
	if again := loadProxyDefaults(e.db); !reflect.DeepEqual(again.Values, want) {
		t.Fatalf("saving the page unchanged changed the defaults: %#v", again.Values)
	}

	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'proxy_defaults_update'`).Scan(&n)
	if n != 2 {
		t.Errorf("%d proxy_defaults_update activity rows, want 2", n)
	}

	// Reset.
	if rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts/defaults/reset", url.Values{}); rec.Code != http.StatusSeeOther {
		t.Fatalf("reset: %d", rec.Code)
	}
	if d := loadProxyDefaults(e.db); !d.Empty() {
		t.Fatalf("defaults after reset: %v", d.Values)
	}
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'proxy_defaults_reset'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d proxy_defaults_reset activity rows, want 1", n)
	}
}

// A defaults value no host may have is refused with the form's message,
// and nothing is stored.
func TestProxyDefaultsRefuseInvalidValues(t *testing.T) {
	e := newSecEnv(t)
	base := submission(renderedFormControls(t, e.defaultsPage(t), "proxy-host-form"))
	for name, set := range map[string]url.Values{
		"bad regexp":           {"block_ua_regexp": {"(unclosed"}},
		"bad trusted proxy":    {"trusted_proxies": {"not-an-ip"}},
		"verify without a CA":  {"client_auth_mode": {"verify_if_given"}},
		"forced without SSL":   {"ssl_enabled": nil, "ssl_forced": {"on"}},
		"bad forward auth URL": {"forward_auth_url": {"javascript:alert(1)"}},
		// Round 2: every account sees the defaults, so no credentials in URLs.
		"forward proxy user:pass":        {"forward_proxy_url": {"http://user:pass@squid.example:3128"}},
		"forward proxy without a scheme": {"forward_proxy_url": {"user:pass@squid.example:3128"}},
		"forward auth userinfo":          {"forward_auth_url": {"https://svc:token@auth.example.com/verify"}},
		"error redirect user only":       {"error_redirect_url": {"https://someone@status.example.com/"}},
	} {
		t.Run(name, func(t *testing.T) {
			form := withValues(base, set)
			for k, v := range set {
				if v == nil {
					form.Del(k)
				}
			}
			rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts/defaults", form)
			if rec.Code == http.StatusSeeOther {
				t.Fatalf("accepted")
			}
			if !strings.Contains(rec.Body.String(), `data-toast="error"`) {
				t.Errorf("no error shown: %s", rec.Body.String()[:200])
			}
			if d := loadProxyDefaults(e.db); !d.Empty() {
				t.Fatalf("stored %v", d.Values)
			}
		})
	}
}

// Stored defaults from another release: unknown (removed or renamed)
// fields and values of the wrong type are ignored and listed; a document
// that is not JSON is ignored as a whole. Nothing fails.
func TestProxyDefaultsStoredDocumentUpgrades(t *testing.T) {
	e := newSecEnv(t)
	if err := models.SetSetting(e.db, settingProxyHostDefaults,
		`{"version":99,"fields":{"RobotsTxtDisallowAll":true,"HSTSPreload":"yes","RemovedSetting":true,"Domains":"x.example.test"},"future":{"a":1}}`); err != nil {
		t.Fatal(err)
	}
	d := loadProxyDefaults(e.db)
	if !reflect.DeepEqual(d.Values, map[string]any{"RobotsTxtDisallowAll": true}) {
		t.Errorf("values = %#v", d.Values)
	}
	if !reflect.DeepEqual(d.Ignored, []string{"Domains", "HSTSPreload", "RemovedSetting"}) {
		t.Errorf("ignored = %v", d.Ignored)
	}
	page := e.defaultsPage(t)
	if !strings.Contains(page, "Domains, HSTSPreload, RemovedSetting") {
		t.Errorf("defaults page does not list the ignored fields")
	}
	rec := e.do(t, "admin", http.MethodGet, "/proxy-hosts/new?mode=advanced", nil)
	if c := controlNamed(renderedFormControls(t, rec.Body.String(), "proxy-host-form"), "robots_txt_disallow_all"); c == nil || !c.checked {
		t.Errorf("the readable default is not pre-filled: %+v", c)
	}
	if c := controlNamed(renderedFormControls(t, rec.Body.String(), "proxy-host-form"), "domains"); c == nil || c.value != "" {
		t.Errorf("an ignored identity field was pre-filled: %+v", c)
	}
	// Saving rewrites the document without the ignored entries.
	e.saveDefaults(t, submission(renderedFormControls(t, page, "proxy-host-form")))
	raw, _ := models.GetSetting(e.db, settingProxyHostDefaults)
	if strings.Contains(raw, "RemovedSetting") || strings.Contains(raw, "HSTSPreload") || !strings.Contains(raw, `"version":1`) {
		t.Errorf("rewritten document: %s", raw)
	}

	if err := models.SetSetting(e.db, settingProxyHostDefaults, `{not json`); err != nil {
		t.Fatal(err)
	}
	d = loadProxyDefaults(e.db)
	if !d.Empty() || !d.Unreadable {
		t.Errorf("unreadable document: %+v", d)
	}
	if !strings.Contains(e.defaultsPage(t), "could not be read") {
		t.Errorf("defaults page does not say the stored defaults are unreadable")
	}
	if rec := e.do(t, "admin", http.MethodGet, "/proxy-hosts/new", nil); rec.Code != http.StatusOK {
		t.Errorf("new host form with unreadable defaults: %d", rec.Code)
	}
}

// --- creating hosts ------------------------------------------------------------

// No defaults (every install before this release): the new-host form is
// byte for byte what it was, in both modes, for both kinds of account.
func TestNewProxyHostFormUnchangedWithoutDefaults(t *testing.T) {
	e := newSecEnv(t)
	for _, who := range []string{"admin", "alice"} {
		for _, guided := range []bool{false, true} {
			u, _ := models.GetUserByID(e.db, e.ids[who])
			path := "/proxy-hosts/new"
			if !guided {
				path += "?mode=advanced"
			}
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req = req.WithContext(context.WithValue(req.Context(), auth.ContextUserKey, u))
			got := httptest.NewRecorder()
			e.s.newProxyHost(got, req)

			// The handler as it was before issue #209.
			certs, _ := e.s.certListForRequest(req)
			want := httptest.NewRecorder()
			e.s.render(want, req, "proxy_host_form.html", e.s.withProfileViewData(e.s.applyDNSViewData(e.s.currentServerID(req), map[string]any{
				"User":         e.s.currentUser(req),
				"Host":         &models.ProxyHost{Enabled: true, SSLEnabled: true, SSLForced: true, HTTP2Support: true, ForwardScheme: "http"},
				"Certificates": certs,
				"Users":        e.s.adminUserList(req),
				"OtherServers": e.s.otherManagedServers(req),
				"Guided":       guided,
				"Section":      "proxy",
			}), 0))
			if got.Body.String() != want.Body.String() {
				t.Errorf("%s guided=%v: the new-host form differs from before with no defaults set", who, guided)
			}
		}
	}
}

// With defaults, the create form (advanced and guided) starts from them,
// for an administrator and for a non-admin account; the non-admin's
// buffer and rate limit values are brought within the account limits.
func TestNewProxyHostFormPrefilledFromDefaults(t *testing.T) {
	e := newSecEnv(t)
	e.setDefaults(t, url.Values{
		"security_headers_enabled": {"on"},
		"hsts_max_age_sec":         {"63072000"},
		"robots_txt_disallow_all":  {"on"},
		"request_buffers_kb":       {"4096"},
		"rate_limit_enabled":       {"on"},
		"rate_limit_events":        {"50000"},
		"rate_limit_window_sec":    {"60"},
	})
	for _, tc := range []struct {
		who        string
		buffersKB  string
		events     string
		adminLink  bool
		pathSuffix string
	}{
		{"admin", "4096", "50000", true, "?mode=advanced"},
		{"admin", "4096", "50000", true, ""},
		{"alice", strconv.Itoa(tenantBufferMaxBytes / 1024), strconv.Itoa(tenantRateLimitMaxEvents), false, "?mode=advanced"},
	} {
		rec := e.do(t, tc.who, http.MethodGet, "/proxy-hosts/new"+tc.pathSuffix, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", tc.who, rec.Code)
		}
		page := rec.Body.String()
		controls := renderedFormControls(t, page, "proxy-host-form")
		if c := controlNamed(controls, "security_headers_enabled"); c == nil || !c.checked {
			t.Errorf("%s%s: security headers not pre-filled", tc.who, tc.pathSuffix)
		}
		if c := controlNamed(controls, "robots_txt_disallow_all"); c == nil || !c.checked {
			t.Errorf("%s%s: robots.txt not pre-filled", tc.who, tc.pathSuffix)
		}
		if c := controlNamed(controls, "hsts_max_age_sec"); c == nil || c.value != "63072000" {
			t.Errorf("%s%s: hsts max age = %+v", tc.who, tc.pathSuffix, c)
		}
		if c := controlNamed(controls, "request_buffers_kb"); c == nil || c.value != tc.buffersKB {
			t.Errorf("%s%s: request buffers = %+v, want %s", tc.who, tc.pathSuffix, c, tc.buffersKB)
		}
		if c := controlNamed(controls, "rate_limit_events"); c == nil || c.value != tc.events {
			t.Errorf("%s%s: rate limit events = %+v, want %s", tc.who, tc.pathSuffix, c, tc.events)
		}
		if c := controlNamed(controls, "domains"); c == nil || c.value != "" {
			t.Errorf("%s%s: domains control = %+v", tc.who, tc.pathSuffix, c)
		}
		if !strings.Contains(page, "data-proxy-defaults-prefilled") {
			t.Errorf("%s%s: no pre-filled notice", tc.who, tc.pathSuffix)
		}
		if got := strings.Contains(page, `href="/proxy-hosts/defaults"`); got != tc.adminLink {
			t.Errorf("%s%s: edit-defaults link shown=%v", tc.who, tc.pathSuffix, got)
		}
	}

	// alice saves the pre-filled form: it passes the non-admin checks.
	alicePage := e.do(t, "alice", http.MethodGet, "/proxy-hosts/new?mode=advanced", nil).Body.String()
	form := withValues(submission(renderedFormControls(t, alicePage, "proxy-host-form")), url.Values{
		"domains": {"app.alice.test"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"},
	})
	if rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("alice could not save the pre-filled form: %d %s", rec.Code, rec.Body.String())
	}
	hosts, _ := models.ListProxyHosts(e.db, 1, 0, true, nil)
	if len(hosts) != 1 {
		t.Fatalf("%d hosts", len(hosts))
	}
	h := hosts[0]
	if !h.SecurityHeadersEnabled || !h.RobotsTxtDisallowAll || h.HSTSMaxAgeSec != 63072000 ||
		h.RequestBuffersKB != tenantBufferMaxBytes/1024 || h.RateLimitEvents != tenantRateLimitMaxEvents || h.OwnerID.Int64 != e.ids["alice"] {
		t.Errorf("alice's host = %+v", h)
	}
}

// A default the non-admin rules refuse is not a way around them: the
// non-admin's create from the pre-filled form is refused like a value they
// typed, while an administrator's goes through.
func TestProxyDefaultsDoNotBypassTenantRules(t *testing.T) {
	e := newSecEnv(t)
	e.setDefaults(t, url.Values{"forward_auth_url": {"http://127.0.0.1:9091/api/verify"}, "security_headers_enabled": {"on"}})
	for _, who := range []string{"alice", "admin"} {
		page := e.do(t, who, http.MethodGet, "/proxy-hosts/new?mode=advanced", nil).Body.String()
		form := withValues(submission(renderedFormControls(t, page, "proxy-host-form")), url.Values{
			"domains": {who + ".fa.test"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"},
		})
		if c := form.Get("forward_auth_url"); c != "http://127.0.0.1:9091/api/verify" {
			t.Fatalf("%s: forward auth not pre-filled: %q", who, c)
		}
		rec := e.do(t, who, http.MethodPost, "/proxy-hosts", form)
		if who == "alice" && rec.Code == http.StatusSeeOther {
			t.Errorf("alice saved a host whose defaulted forward auth points at loopback")
		}
		if who == "admin" && rec.Code != http.StatusSeeOther {
			t.Errorf("admin: %d %s", rec.Code, rec.Body.String())
		}
	}
	hosts, _ := models.ListProxyHosts(e.db, 1, 0, true, nil)
	if len(hosts) != 1 || hosts[0].Domains != "admin.fa.test" {
		t.Errorf("hosts = %+v", hosts)
	}

	// Same through the REST API; the error says the value came from the
	// defaults and how to leave them out.
	rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "api.alice.test", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true})
	if rec.Code == http.StatusCreated {
		t.Errorf("API: alice's create with a loopback forward auth default was accepted")
	}
	// The hint names the filled fields by their API keys (a field the API
	// does not take by its JSON-export name).
	if body := rec.Body.String(); !strings.Contains(body, "the proxy host defaults set security_headers_enabled, ForwardAuthURL") || !strings.Contains(body, `apply_defaults\": false`) {
		t.Errorf("API error does not point at the defaults: %s", body)
	}
	rec = e.apiJSON(t, "alice", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "api.alice.test", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true, "apply_defaults": false})
	if rec.Code != http.StatusCreated {
		t.Errorf("API: alice's create without the defaults: %d %s", rec.Code, rec.Body.String())
	}
	// No defaults filled, no hint.
	if got := apiDefaultsHint("x", nil); got != "x" {
		t.Errorf("hint without defaults: %q", got)
	}
	for k, want := range map[string]string{"SecurityHeadersEnabled": "security_headers_enabled", "HSTSPreload": "hsts_preload",
		"ClientAuthCAFiles": "client_auth_ca_files", "XRobotsTag": "XRobotsTag"} {
		if got := apiProxyFieldKey(k); got != want {
			t.Errorf("apiProxyFieldKey(%s) = %q, want %q", k, got, want)
		}
	}
}

// Only administrators can see or change the defaults or apply them.
func TestProxyDefaultsAreAdminOnly(t *testing.T) {
	e := newSecEnv(t)
	e.setDefaults(t, url.Values{"robots_txt_disallow_all": {"on"}})
	before, _ := models.GetSetting(e.db, settingProxyHostDefaults)
	id, _ := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "a.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true})
	for _, who := range []string{"alice", "viewer"} {
		for _, req := range []struct {
			method, path string
			form         url.Values
		}{
			{http.MethodGet, "/proxy-hosts/defaults", nil},
			{http.MethodPost, "/proxy-hosts/defaults", url.Values{"forward_port": {"0"}, "hsts_preload": {"on"}}},
			{http.MethodPost, "/proxy-hosts/defaults/reset", url.Values{}},
			{http.MethodPost, "/proxy-hosts/bulk-apply-defaults", url.Values{"ids[]": {strconv.FormatInt(id, 10)}, "confirm": {"1"}}},
		} {
			rec := e.do(t, who, req.method, req.path, req.form)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s %s: %d, want 403", who, req.method, req.path, rec.Code)
			}
		}
	}
	if after, _ := models.GetSetting(e.db, settingProxyHostDefaults); after != before {
		t.Errorf("defaults changed: %s", after)
	}
	if h, _ := models.GetProxyHost(e.db, id); h.RobotsTxtDisallowAll {
		t.Errorf("a non-admin applied the defaults")
	}
	// The handlers refuse on their own too, whatever the routing.
	for _, h := range []http.HandlerFunc{e.s.getProxyHostDefaults, e.s.postProxyHostDefaults, e.s.postProxyHostDefaultsReset, e.s.bulkApplyProxyDefaults} {
		u, _ := models.GetUserByID(e.db, e.ids["alice"])
		req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(""))
		req = req.WithContext(context.WithValue(req.Context(), auth.ContextUserKey, u))
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("handler without the route gate: %d", rec.Code)
		}
	}
	// The list page offers the defaults to administrators only.
	if page := e.do(t, "admin", http.MethodGet, "/proxy-hosts", nil).Body.String(); !strings.Contains(page, "data-proxy-defaults-link") || !strings.Contains(page, `action="/proxy-hosts/bulk-apply-defaults"`) {
		t.Errorf("admin's proxy host list lacks the defaults link or bulk action")
	}
	if page := e.do(t, "alice", http.MethodGet, "/proxy-hosts", nil).Body.String(); strings.Contains(page, "data-proxy-defaults-link") || strings.Contains(page, "bulk-apply-defaults") {
		t.Errorf("a non-admin's proxy host list offers the defaults")
	}
}

// The REST API fills what a create request leaves out; what it sends —
// even false — wins; apply_defaults:false opts out; updates never apply.
func TestAPICreateAppliesDefaultsToMissingFields(t *testing.T) {
	e := newSecEnv(t)
	e.setDefaults(t, url.Values{
		"security_headers_enabled": {"on"},
		"robots_txt_disallow_all":  {"on"},
		"compression_enabled":      {"on"},
		"ssl_forced":               nil,
		"x_robots_tag":             {"noindex"},
	})
	var out map[string]any
	create := func(body map[string]any) *models.ProxyHost {
		t.Helper()
		rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/proxy-hosts", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
		}
		out = nil
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		h, _ := models.GetProxyHost(e.db, int64(out["id"].(float64)))
		return h
	}
	h := create(map[string]any{"domains": "a.api.test", "forward_host": "10.0.0.5", "forward_port": 80, "enabled": true,
		"ssl_enabled": true, "ssl_forced": true, "Compression_Enabled": false})
	if !h.SecurityHeadersEnabled || !h.RobotsTxtDisallowAll || h.XRobotsTag != "noindex" {
		t.Errorf("missing fields not filled from the defaults: %+v", h)
	}
	if !h.SSLForced || h.CompressionEnabled {
		t.Errorf("fields the request sent were overridden (ssl_forced=%v compression=%v)", h.SSLForced, h.CompressionEnabled)
	}
	// By the API's JSON keys; a field the API does not take keeps its name
	// from the JSON export.
	if got, want := fmt.Sprint(out["defaults_applied"]), "[security_headers_enabled RobotsTxtDisallowAll XRobotsTag]"; got != want {
		t.Errorf("defaults_applied = %s, want %s", got, want)
	}
	// encoding/json matches keys with Unicode case folding ("ſ" is "s"); a
	// key it reads as ssl_forced counts as sent.
	h = create(map[string]any{"domains": "f.api.test", "forward_host": "10.0.0.5", "forward_port": 80, "enabled": true,
		"ssl_enabled": true, "ſsl_forced": true})
	if !h.SSLForced {
		t.Errorf("a folded key the decoder read as ssl_forced was overridden by the default")
	}
	h = create(map[string]any{"domains": "b.api.test", "forward_host": "10.0.0.5", "forward_port": 80, "enabled": true, "apply_defaults": false})
	if h.SecurityHeadersEnabled || h.RobotsTxtDisallowAll || h.XRobotsTag != "" {
		t.Errorf("apply_defaults:false still applied them: %+v", h)
	}
	if _, ok := out["defaults_applied"]; ok {
		t.Errorf("defaults_applied present with apply_defaults:false")
	}
	// An update leaves the host as it is apart from what it sends.
	rec := e.apiJSON(t, "admin", http.MethodPut, "/api/v1/proxy-hosts/"+strconv.FormatInt(h.ID, 10), map[string]any{"notes": "x"})
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	if h2, _ := models.GetProxyHost(e.db, h.ID); h2.SecurityHeadersEnabled || h2.RobotsTxtDisallowAll {
		t.Errorf("an API update applied the defaults")
	}
	// The API reference says so.
	if page := e.do(t, "admin", http.MethodGet, "/api/docs", nil).Body.String(); !strings.Contains(page, "data-api-proxy-defaults") || !strings.Contains(page, "apply_defaults") {
		t.Errorf("the API docs do not describe the defaults")
	}
}

// apiGivenProxyFields tells sent fields by name: every field of the API
// input must have the same name on ProxyHost, or a value the request sent
// for it would be taken as missing and replaced by a default.
func TestAPIProxyHostInputFieldsAreProxyHostFields(t *testing.T) {
	host := reflect.TypeOf(models.ProxyHost{})
	in := reflect.TypeOf(apiProxyHostInput{})
	for i := 0; i < in.NumField(); i++ {
		name := in.Field(i).Name
		if name == "ApplyDefaults" || name == "MiddlewareProfileID" { // not ProxyHost columns
			continue
		}
		if _, ok := host.FieldByName(name); !ok {
			t.Errorf("apiProxyHostInput.%s has no ProxyHost field of the same name", name)
		}
	}
	// A create body over the cap is refused before it is read in full.
	e := newSecEnv(t)
	rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "big.api.test", "forward_host": "10.0.0.5", "forward_port": 80, "notes": strings.Repeat("x", apiProxyHostMaxBody)})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", rec.Code)
	}
}

// With no defaults the API creates exactly the host it did before.
func TestAPICreateUnchangedWithoutDefaults(t *testing.T) {
	e := newSecEnv(t)
	body := map[string]any{"domains": "a.api.test", "forward_host": "10.0.0.5", "forward_port": 80, "enabled": true}
	rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/proxy-hosts", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "defaults_applied") {
		t.Errorf("the response changed with no defaults set: %s", rec.Body.String())
	}
	body["domains"], body["apply_defaults"] = "b.api.test", false
	rec2 := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/proxy-hosts", body)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec2.Code, rec2.Body.String())
	}
	hosts, _ := models.ListProxyHosts(e.db, 1, 0, true, nil)
	if len(hosts) != 2 {
		t.Fatalf("%d hosts", len(hosts))
	}
	a, b := hosts[0], hosts[1]
	for _, x := range []*models.ProxyHost{&a, &b} {
		x.ID, x.Domains, x.CreatedAt, x.UpdatedAt, x.SortOrder = 0, "", a.CreatedAt, a.UpdatedAt, 0
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("a create without defaults differs from one with apply_defaults:false")
	}
}

// --- existing hosts --------------------------------------------------------------

// Setting defaults changes no existing host — not its row, not its edit
// form, not the config a sync sends to Caddy.
func TestProxyDefaultsDoNotChangeExistingHosts(t *testing.T) {
	e := newSecEnv(t)
	id, err := models.CreateProxyHost(e.db, 1, 0, &models.ProxyHost{Domains: "old.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, SSLEnabled: true, SSLForced: true})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := models.GetProxyHost(e.db, id)
	loadBody := func() string {
		t.Helper()
		if err := e.s.syncCaddy(1, false); err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		for i := len(e.reqs) - 1; i >= 0; i-- {
			if strings.HasPrefix(e.reqs[i], "POST /load") {
				return e.reqs[i]
			}
		}
		t.Fatal("no /load")
		return ""
	}
	configBefore := loadBody()
	e.setDefaults(t, url.Values{"security_headers_enabled": {"on"}, "robots_txt_disallow_all": {"on"}, "compression_enabled": {"on"}})
	after, _ := models.GetProxyHost(e.db, id)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("the host row changed when defaults were saved")
	}
	if configAfter := loadBody(); configAfter != configBefore {
		t.Errorf("the synced config changed when defaults were saved")
	}
	page := e.do(t, "admin", http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(id, 10)+"/edit", nil).Body.String()
	controls := renderedFormControls(t, page, "proxy-host-form")
	if c := controlNamed(controls, "security_headers_enabled"); c == nil || c.checked {
		t.Errorf("the edit form shows the defaults instead of the host's own values")
	}
	if strings.Contains(page, "data-proxy-defaults-prefilled") {
		t.Errorf("the edit form says it is pre-filled")
	}
}

func (e *secEnv) applyDefaults(t *testing.T, form url.Values) string {
	t.Helper()
	rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts/bulk-apply-defaults", form)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk-apply-defaults: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// confirmDefaults posts the confirm form of an apply preview page.
func (e *secEnv) confirmDefaults(t *testing.T, preview string) string {
	t.Helper()
	return e.applyDefaults(t, submission(renderedFormControls(t, preview, "proxy-defaults-confirm")))
}

// applyHostSection returns the page's section for one host.
func applyHostSection(t *testing.T, page string, id int64) string {
	t.Helper()
	marker := `data-apply-host="` + strconv.FormatInt(id, 10) + `"`
	i := strings.Index(page, marker)
	if i < 0 {
		t.Fatalf("host %d not on the apply page", id)
	}
	rest := page[i:]
	if j := strings.Index(rest, "</section>"); j > 0 {
		rest = rest[:j]
	}
	return rest
}

// The apply preview lists, per host, exactly the fields that change (from
// and to), the hosts that already match, and the hosts that would be
// skipped with the reason: a tenant's host the defaults would take past the
// non-admin limits, a host on another server. Nothing is saved and Caddy is
// not called until it is confirmed; then the ready hosts change, the others
// do not, and each is in the Activity Log.
func TestBulkApplyProxyDefaultsPreviewThenApply(t *testing.T) {
	e := newSecEnv(t)
	server2, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "second", AdminURL: "http://second.invalid:2019", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(serverID, owner int64, domains string, p models.ProxyHost) int64 {
		t.Helper()
		p.Domains, p.ForwardScheme, p.ForwardHost, p.ForwardPort, p.Enabled, p.SSLEnabled, p.SSLForced = domains, "http", "203.0.113.9", 80, true, true, true
		id, err := models.CreateProxyHost(e.db, serverID, owner, &p)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := mk(1, 0, "a.example.test", models.ProxyHost{})
	b := mk(1, 0, "b.example.test", models.ProxyHost{SecurityHeadersEnabled: true, RobotsTxtDisallowAll: true, RequestBuffersKB: 4096})
	c := mk(1, e.ids["alice"], "c.alice.test", models.ProxyHost{})
	d := mk(server2, 0, "d.example.test", models.ProxyHost{})
	e.setDefaults(t, url.Values{"security_headers_enabled": {"on"}, "robots_txt_disallow_all": {"on"}, "request_buffers_kb": {"4096"}})

	snapshot := func() map[int64]models.ProxyHost {
		out := map[int64]models.ProxyHost{}
		for _, id := range []int64{a, b, c, d} {
			h, _ := models.GetProxyHost(e.db, id)
			out[id] = *h
		}
		return out
	}
	loads := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		n := 0
		for _, r := range e.reqs {
			if strings.HasPrefix(r, "POST /load") {
				n++
			}
		}
		return n
	}
	ids := url.Values{"ids[]": {strconv.FormatInt(a, 10), strconv.FormatInt(b, 10), strconv.FormatInt(c, 10), strconv.FormatInt(d, 10)}}
	before, loadsBefore := snapshot(), loads()

	page := e.applyDefaults(t, ids)
	sa := applyHostSection(t, page, a)
	for _, f := range []string{"SecurityHeadersEnabled", "RobotsTxtDisallowAll", "RequestBuffersKB"} {
		if !strings.Contains(sa, `data-apply-change="`+f+`"`) {
			t.Errorf("host A: %s not listed as changing", f)
		}
	}
	if !strings.Contains(sa, `data-apply-status="ready"`) || !strings.Contains(sa, ">off<") || !strings.Contains(sa, ">4096<") {
		t.Errorf("host A section: %s", sa)
	}
	if sb := applyHostSection(t, page, b); !strings.Contains(sb, `data-apply-status="unchanged"`) || strings.Contains(sb, "data-apply-change") {
		t.Errorf("host B should already match: %s", sb)
	}
	if sc := applyHostSection(t, page, c); !strings.Contains(sc, `data-apply-status="skipped"`) || !strings.Contains(sc, "non-admin account may buffer") || !strings.Contains(sc, "alice@t") {
		t.Errorf("host C should be skipped by the non-admin buffer limit: %s", sc)
	}
	if sd := applyHostSection(t, page, d); !strings.Contains(sd, `data-apply-status="skipped"`) || !strings.Contains(sd, "another server") {
		t.Errorf("host D should be skipped as on another server: %s", sd)
	}
	if !strings.Contains(page, "1 host(s) will change, 1 already match, 2 will be skipped") || !strings.Contains(page, "data-apply-confirm") {
		t.Errorf("summary / confirm form missing")
	}
	if !reflect.DeepEqual(before, snapshot()) || loads() != loadsBefore {
		t.Fatalf("the preview changed a host or called Caddy")
	}

	// Choosing fields: only robots.txt, which the tenant rules allow on C.
	page = e.applyDefaults(t, withValues(ids, url.Values{"fields_chosen": {"1"}, "field": {"RobotsTxtDisallowAll"}}))
	if sa := applyHostSection(t, page, a); strings.Contains(sa, `data-apply-change="SecurityHeadersEnabled"`) || !strings.Contains(sa, `data-apply-change="RobotsTxtDisallowAll"`) {
		t.Errorf("field choice ignored for A: %s", sa)
	}
	if sc := applyHostSection(t, page, c); !strings.Contains(sc, `data-apply-status="ready"`) {
		t.Errorf("C should be ready with robots.txt only: %s", sc)
	}

	// Confirm, all fields.
	page = e.confirmDefaults(t, e.applyDefaults(t, ids))
	if !strings.Contains(page, "Defaults applied to 1 host(s). 2 skipped, 1 already matched.") {
		t.Errorf("result line missing: %s", page)
	}
	after := snapshot()
	ha := after[a]
	if !ha.SecurityHeadersEnabled || !ha.RobotsTxtDisallowAll || ha.RequestBuffersKB != 4096 {
		t.Errorf("A not updated: %+v", ha)
	}
	wantA := before[a]
	wantA.SecurityHeadersEnabled, wantA.RobotsTxtDisallowAll, wantA.RequestBuffersKB, wantA.UpdatedAt = true, true, 4096, ha.UpdatedAt
	if ha.RowVersion != wantA.RowVersion+1 {
		t.Errorf("A row_version %d, want %d (T-1168)", ha.RowVersion, wantA.RowVersion+1)
	}
	wantA.RowVersion = ha.RowVersion
	if !reflect.DeepEqual(wantA, ha) {
		t.Errorf("applying changed more than the listed fields on A")
	}
	for _, id := range []int64{b, c, d} {
		x, y := before[id], after[id]
		if !reflect.DeepEqual(x, y) {
			t.Errorf("host %d changed", id)
		}
	}
	if loads() == loadsBefore {
		t.Errorf("Caddy was neither asked nor synced")
	}
	type logRow struct {
		action, target, detail string
		success                bool
	}
	rows, _ := e.db.Query(`SELECT action, target, detail, success FROM activity_log WHERE action IN ('proxy_defaults_apply','proxy_bulk_defaults') ORDER BY id`)
	var got []logRow
	for rows.Next() {
		var r logRow
		_ = rows.Scan(&r.action, &r.target, &r.detail, &r.success)
		got = append(got, r)
	}
	rows.Close()
	if len(got) != 3 {
		t.Fatalf("activity rows = %+v", got)
	}
	byTarget := map[string]logRow{}
	for _, r := range got {
		byTarget[r.target] = r
	}
	if r := byTarget["proxy:"+strconv.FormatInt(c, 10)]; r.success || !strings.Contains(r.detail, "c.alice.test: skipped: Request buffering") {
		t.Errorf("skipped host's log row = %+v", r)
	}
	if r := byTarget["proxy:"+strconv.FormatInt(a, 10)]; !r.success || r.detail != "a.example.test: SecurityHeadersEnabled, RequestBuffersKB, RobotsTxtDisallowAll" {
		t.Errorf("applied host's log row = %+v", r)
	}
	if got[2].action != "proxy_bulk_defaults" || !strings.Contains(got[2].detail, "1 proxy host(s), 1 skipped") {
		t.Errorf("summary row = %+v", got[2])
	}

	// Confirm robots.txt only: C (alice's) now gets it, within her rules.
	e.confirmDefaults(t, e.applyDefaults(t, withValues(ids, url.Values{"fields_chosen": {"1"}, "field": {"RobotsTxtDisallowAll"}})))
	if hc, _ := models.GetProxyHost(e.db, c); !hc.RobotsTxtDisallowAll || hc.RequestBuffersKB != 0 || hc.SecurityHeadersEnabled {
		t.Errorf("C after robots-only apply: %+v", hc)
	}
	// Applying again changes nothing.
	page = e.applyDefaults(t, withValues(ids, url.Values{"fields_chosen": {"1"}, "field": {"RobotsTxtDisallowAll"}}))
	if !strings.Contains(page, "data-apply-nothing") {
		t.Errorf("nothing left to apply, yet the page offers a confirmation")
	}
}

// applyEnv drives bulkApplyProxyDefaults against a fake Caddy whose /load
// answers are decided per test, counting the loads.
type applyEnv struct {
	s        *Server
	db       *sql.DB
	serverID int64
	mu       sync.Mutex
	ok       int
	refused  int
	// refuse decides a /load; onLoad runs on each one (n counts from 1).
	refuse func(body string) bool
	onLoad func(n int)
	// noWAF makes the fake Caddy lack the Coraza module (T-1162).
	noWAF bool
}

func newApplyEnv(t *testing.T, refuse func(body string) bool) *applyEnv {
	t.Helper()
	a := &applyEnv{refuse: refuse}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/config"):
			_, _ = w.Write([]byte(`{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`))
		case r.URL.Path == "/adapt" && a.noWAF:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"Caddyfile:4: unrecognized directive: coraza_waf - not a registered directive"}`))
		case r.URL.Path == "/load":
			body, _ := io.ReadAll(r.Body)
			a.mu.Lock()
			n := a.ok + a.refused + 1
			bad := a.refuse != nil && a.refuse(string(body))
			if bad {
				a.refused++
			} else {
				a.ok++
			}
			onLoad := a.onLoad
			a.mu.Unlock()
			if onLoad != nil {
				onLoad(n)
			}
			if bad {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"loading config: the bad host cannot have that"}`))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(fake.Close)
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	a.db = conn
	a.serverID, err = models.CreateCaddyServer(conn, &models.CaddyServer{Name: "primary", AdminURL: fake.URL, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	tpls, err := parseTemplates(os.DirFS("../../web/templates"))
	if err != nil {
		t.Fatal(err)
	}
	a.s = &Server{DB: conn, Caddy: caddy.New(fake.URL, "", ""), Templates: tpls,
		healthFailures: map[int64]int{}, appHealth: map[int64]appHealthEntry{}, runtimeLogTimers: map[int64]*time.Timer{}}
	return a
}

func (a *applyEnv) host(t *testing.T, domains string) int64 {
	t.Helper()
	id, err := models.CreateProxyHost(a.db, a.serverID, 0, &models.ProxyHost{Domains: domains, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (a *applyEnv) loads() (ok, refused int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ok, a.refused
}

// post sends form to the handler as an administrator, with ctx.
func (a *applyEnv) post(t *testing.T, ctx context.Context, form url.Values) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/proxy-hosts/bulk-apply-defaults", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: serverCookie, Value: strconv.FormatInt(a.serverID, 10)})
	admin := &models.User{ID: 1, Email: "admin@t", Role: models.RoleAdmin}
	req = req.WithContext(context.WithValue(ctx, auth.ContextUserKey, admin))
	rec := httptest.NewRecorder()
	a.s.bulkApplyProxyDefaults(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// previewThenConfirm shows the preview for ids, then posts its confirm form
// with ctx, and returns the result page.
func (a *applyEnv) previewThenConfirm(t *testing.T, ctx context.Context, ids []int64) string {
	t.Helper()
	form := url.Values{}
	for _, id := range ids {
		form.Add("ids[]", strconv.FormatInt(id, 10))
	}
	preview := a.post(t, context.Background(), form)
	return a.post(t, ctx, submission(renderedFormControls(t, preview, "proxy-defaults-confirm")))
}

func robotsRouteFor(body, domain string) bool {
	var cfg map[string]any
	if json.Unmarshal([]byte(body), &cfg) != nil {
		return false
	}
	servers, _ := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	for _, srv := range servers {
		routes, _ := srv.(map[string]any)["routes"].([]any)
		for _, rt := range routes {
			b, _ := json.Marshal(rt)
			if strings.Contains(string(b), `"`+domain+`"`) && strings.Contains(string(b), "Disallow: /") {
				return true
			}
		}
	}
	return false
}

// Caddy refuses the batch: the host it refuses is found and skipped with
// Caddy's message, the others are applied, and Caddy ends up synced from the
// database.
func TestBulkApplyProxyDefaultsSkipsHostsCaddyRefuses(t *testing.T) {
	a := newApplyEnv(t, func(body string) bool { return robotsRouteFor(body, "bad.example.test") })
	good := a.host(t, "good.example.test")
	bad := a.host(t, "bad.example.test")
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	page := a.previewThenConfirm(t, context.Background(), []int64{good, bad})
	if sb := applyHostSection(t, page, bad); !strings.Contains(sb, `data-apply-status="skipped"`) || !strings.Contains(sb, "the bad host cannot have that") {
		t.Errorf("bad host: %s", sb)
	}
	if sg := applyHostSection(t, page, good); !strings.Contains(sg, `data-apply-status="applied"`) {
		t.Errorf("good host: %s", sg)
	}
	hg, _ := models.GetProxyHost(a.db, good)
	hb, _ := models.GetProxyHost(a.db, bad)
	if !hg.RobotsTxtDisallowAll || hb.RobotsTxtDisallowAll {
		t.Errorf("good=%v bad=%v", hg.RobotsTxtDisallowAll, hb.RobotsTxtDisallowAll)
	}
	// both (refused), good alone, good again as the rest, the sync.
	if ok, refused := a.loads(); refused != 1 || ok < 2 || ok+refused > 4 {
		t.Errorf("loads: %d refused, %d accepted", refused, ok)
	}
}

// With one host Caddy refuses among 150, finding it costs about log2(n)+1
// loads, not one per host (round 1 made 152).
func TestBulkApplyProxyDefaultsFindsARefusedHostInLogLoads(t *testing.T) {
	a := newApplyEnv(t, func(body string) bool { return robotsRouteFor(body, "h077.example.test") })
	var ids []int64
	for i := 0; i < 150; i++ {
		ids = append(ids, a.host(t, fmt.Sprintf("h%03d.example.test", i)))
	}
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	page := a.previewThenConfirm(t, context.Background(), ids)
	if !strings.Contains(page, "Defaults applied to 149 host(s). 1 skipped") {
		t.Errorf("result: %s", page[strings.Index(page, "data-apply-result"):][:300])
	}
	if sb := applyHostSection(t, page, ids[77]); !strings.Contains(sb, "the bad host cannot have that") {
		t.Errorf("h077: %s", sb)
	}
	// 1 (all) + 8 (binary search, ceil(log2 150)) + 1 (the other 149) + 1 sync.
	if ok, refused := a.loads(); ok+refused > 11 {
		t.Errorf("%d loads (%d refused) to find one refused host among 150", ok+refused, refused)
	}
	for i, id := range ids {
		h, _ := models.GetProxyHost(a.db, id)
		if h.RobotsTxtDisallowAll != (i != 77) {
			t.Errorf("host %d: robots=%v", i, h.RobotsTxtDisallowAll)
		}
	}
}

// When Caddy refuses everything, the number of loads is capped; the hosts
// not cleared by then are skipped with Caddy's message and a hint to apply
// to fewer hosts, and no host changes.
func TestBulkApplyProxyDefaultsCapsCaddyLoads(t *testing.T) {
	a := newApplyEnv(t, func(body string) bool { return strings.Contains(body, "Disallow: /") })
	var ids []int64
	for i := 0; i < 150; i++ {
		ids = append(ids, a.host(t, fmt.Sprintf("h%03d.example.test", i)))
	}
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	page := a.previewThenConfirm(t, context.Background(), ids)
	// The checks, plus the resync of the stored state.
	if ok, refused := a.loads(); ok+refused > proxyDefaultsApplyMaxLoads+1 {
		t.Errorf("%d loads (%d refused); the cap is %d", ok+refused, refused, proxyDefaultsApplyMaxLoads)
	}
	if !strings.Contains(page, "Defaults applied to 0 host(s). 150 skipped") || !strings.Contains(page, "Apply the defaults to fewer hosts at a time") {
		t.Errorf("result page lacks the outcome or the hint")
	}
	for _, id := range ids {
		if h, _ := models.GetProxyHost(a.db, id); h.RobotsTxtDisallowAll {
			t.Fatalf("host %d changed although Caddy refused everything", id)
		}
	}
}

// The request is checked between loads: once it is cancelled, no more loads
// are made and nothing is applied; a request cancelled before the apply
// makes none.
func TestBulkApplyProxyDefaultsStopsWhenTheRequestEnds(t *testing.T) {
	a := newApplyEnv(t, func(body string) bool { return strings.Contains(body, "Disallow: /") })
	var ids []int64
	for i := 0; i < 20; i++ {
		ids = append(ids, a.host(t, fmt.Sprintf("h%03d.example.test", i)))
	}
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.onLoad = func(int) { cancel() } // the client goes away during the first check
	page := a.previewThenConfirm(t, ctx, ids)
	// The first check, plus the resync of the stored state.
	if ok, refused := a.loads(); ok+refused > 2 {
		t.Errorf("%d loads after the request ended", ok+refused)
	}
	if !strings.Contains(page, "The request ended before Caddy had checked this host") {
		t.Errorf("skip reason missing")
	}

	b := newApplyEnv(t, nil)
	id := b.host(t, "one.example.test")
	if err := saveProxyDefaults(b.db, map[string]any{"RobotsTxtDisallowAll": true}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	preview := b.post(t, context.Background(), url.Values{"ids[]": {strconv.FormatInt(id, 10)}})
	gone, stop := context.WithCancel(context.Background())
	stop()
	b.post(t, gone, submission(renderedFormControls(t, preview, "proxy-defaults-confirm")))
	if ok, refused := b.loads(); ok+refused != 0 {
		t.Errorf("%d loads for a request that had already ended", ok+refused)
	}
	if h, _ := models.GetProxyHost(b.db, id); h.RobotsTxtDisallowAll {
		t.Errorf("applied after the request ended")
	}
}

// The confirmation applies the preview it was given: when a previewed
// default's value (or a host) changed since, nothing is applied and the new
// preview is shown; a default added since is not applied.
func TestBulkApplyProxyDefaultsConfirmIsTheReviewedPreview(t *testing.T) {
	a := newApplyEnv(t, nil)
	id := a.host(t, "one.example.test")
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true, "XRobotsTag": "noindex"}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"ids[]": {strconv.FormatInt(id, 10)}}
	preview := a.post(t, context.Background(), form)
	confirm := submission(renderedFormControls(t, preview, "proxy-defaults-confirm"))
	if confirm.Get("plan") == "" {
		t.Fatal("the confirm form carries no plan")
	}
	// A previewed default's value changes after the preview.
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true, "XRobotsTag": "noindex, nofollow"}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	page := a.post(t, context.Background(), confirm)
	if !strings.Contains(page, "data-apply-stale") || strings.Contains(page, "data-apply-result") || !strings.Contains(page, "noindex, nofollow") {
		t.Errorf("a stale confirmation was not refused with the new preview")
	}
	if h, _ := models.GetProxyHost(a.db, id); h.RobotsTxtDisallowAll || h.XRobotsTag != "" {
		t.Errorf("a stale confirmation applied: robots=%v x-robots=%q", h.RobotsTxtDisallowAll, h.XRobotsTag)
	}
	if ok, refused := a.loads(); ok+refused != 0 {
		t.Errorf("a stale confirmation called Caddy")
	}
	// A confirmation without a plan is a preview too.
	confirm.Del("plan")
	if page := a.post(t, context.Background(), confirm); !strings.Contains(page, "data-apply-stale") {
		t.Errorf("a confirmation without a plan was not refused")
	}
	// The host changes after the preview.
	preview = a.post(t, context.Background(), form)
	confirm = submission(renderedFormControls(t, preview, "proxy-defaults-confirm"))
	h, _ := models.GetProxyHost(a.db, id)
	h.XRobotsTag = "all"
	if err := models.UpdateProxyHost(a.db, h); err != nil {
		t.Fatal(err)
	}
	page = a.post(t, context.Background(), confirm)
	if !strings.Contains(page, "data-apply-stale") || !strings.Contains(page, ">all<") {
		t.Errorf("a confirmation after the host changed was not refused with the new diff")
	}
	// A default added after the preview is not applied by its confirmation.
	newConfirm := submission(renderedFormControls(t, page, "proxy-defaults-confirm"))
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true, "XRobotsTag": "noindex, nofollow", "CompressionEnabled": true}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	page = a.post(t, context.Background(), newConfirm)
	if !strings.Contains(page, "Defaults applied to 1 host(s)") {
		t.Errorf("the reviewed preview was not applied")
	}
	if h, _ := models.GetProxyHost(a.db, id); !h.RobotsTxtDisallowAll || h.XRobotsTag != "noindex, nofollow" || h.CompressionEnabled {
		t.Errorf("after the reviewed apply: robots=%v x-robots=%q compression=%v", h.RobotsTxtDisallowAll, h.XRobotsTag, h.CompressionEnabled)
	}
}

// A host edited while the defaults are being checked keeps the edit: it is
// skipped (the checks did not see it), and the other hosts get only the
// planned fields.
func TestBulkApplyProxyDefaultsKeepsAConcurrentEdit(t *testing.T) {
	a := newApplyEnv(t, nil)
	idA := a.host(t, "a.example.test")
	idB := a.host(t, "b.example.test")
	if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true}, "admin@t"); err != nil {
		t.Fatal(err)
	}
	a.onLoad = func(n int) {
		if n != 1 {
			return
		}
		h, _ := models.GetProxyHost(a.db, idB)
		h.Notes = "edited during the apply"
		h.ForwardPort = 8081
		_ = models.UpdateProxyHost(a.db, h)
	}
	page := a.previewThenConfirm(t, context.Background(), []int64{idA, idB})
	if sb := applyHostSection(t, page, idB); !strings.Contains(sb, `data-apply-status="skipped"`) || !strings.Contains(sb, "was edited while the defaults were being applied") {
		t.Errorf("B: %s", sb)
	}
	hb, _ := models.GetProxyHost(a.db, idB)
	if hb.Notes != "edited during the apply" || hb.ForwardPort != 8081 || hb.RobotsTxtDisallowAll {
		t.Errorf("B lost the edit or got the defaults: notes=%q port=%d robots=%v", hb.Notes, hb.ForwardPort, hb.RobotsTxtDisallowAll)
	}
	if ha, _ := models.GetProxyHost(a.db, idA); !ha.RobotsTxtDisallowAll {
		t.Errorf("A not applied")
	}
}

// --- real Caddy ----------------------------------------------------------------

// A host created from the defaults, and one they were applied to, build a
// route that stock Caddy accepts.
func TestProxyDefaultsHostPassesCaddyValidate(t *testing.T) {
	e := newSecEnv(t)
	e.setDefaults(t, url.Values{
		"security_headers_enabled": {"on"},
		"hsts_preload":             {"on"},
		"hsts_include_subdomains":  {"on"},
		"hsts_max_age_sec":         {"63072000"},
		"robots_txt_disallow_all":  {"on"},
		"x_robots_tag":             {"noindex, nofollow"},
		"block_bot_user_agents":    {"on"},
		"compression_enabled":      {"on"},
		"upstream_timeout_sec":     {"30"},
		"request_buffers_kb":       {"64"},
		"access_list":              {"10.0.0.0/8, 192.168.0.0/16"},
		"rate_limit_enabled":       {"on"},
		"rate_limit_events":        {"100"},
		"rate_limit_window_sec":    {"60"},
		"x_frame_options":          {"DENY"},
		"referrer_policy":          {"no-referrer"},
	})
	d := loadProxyDefaults(e.db)
	if len(d.Values) < 10 {
		t.Fatalf("defaults = %v", d.Values)
	}
	created := newProxyHostFromDefaults(d, &models.User{Role: models.RoleAdmin})
	created.ID, created.Domains, created.ForwardHost, created.ForwardPort = 1, "new.example.test", "10.0.0.5", 8080

	id, _ := models.CreateProxyHost(e.db, 1, 0, &models.ProxyHost{Domains: "old.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.6", ForwardPort: 80, Enabled: true})
	e.confirmDefaults(t, e.applyDefaults(t, url.Values{"ids[]": {strconv.FormatInt(id, 10)}}))
	applied, _ := models.GetProxyHost(e.db, id)
	if !applied.RobotsTxtDisallowAll || applied.HSTSMaxAgeSec != 63072000 {
		t.Fatalf("defaults not applied: %+v", applied)
	}
	routes := []any{caddy.BuildProxyRoute(created, nil), caddy.BuildProxyRoute(*applied, nil)}
	b, _ := json.Marshal(routes)
	for _, want := range []string{"Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload", "Disallow: /", "\"encodings\"", "noindex, nofollow", "192.168.0.0/16"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("generated routes lack %q", want)
		}
	}
	out, ok := caddyValidateRoutes(t, routes)
	if !ok {
		t.Skip("SKIPPED: no `caddy` binary on PATH — the routes were NOT validated by Caddy")
	}
	if out != "" {
		t.Fatalf("caddy validate refused the defaulted hosts' routes:\n%s", out)
	}
}

func TestProxyDefaultValuesEqualAndDisplay(t *testing.T) {
	for _, c := range []struct {
		a, b any
		want bool
	}{
		{"", "{}", true}, {"[]", "", true}, {" x\n", "x", true}, {"x", "y", false},
		{true, true, true}, {true, false, false}, {int64(0), int64(0), true}, {int64(1), int64(2), false},
		{"1", int64(1), false},
	} {
		if got := proxyDefaultValuesEqual(c.a, c.b); got != c.want {
			t.Errorf("equal(%#v, %#v) = %v", c.a, c.b, got)
		}
	}
	long := strings.Repeat("a", 200)
	for v, want := range map[any]string{true: "on", false: "off", int64(42): "42", "": "(empty)", "{}": "(empty)", "a\n  b": "a b", long: strings.Repeat("a", 90) + "…"} {
		if got := proxyDefaultDisplay(v); got != want {
			t.Errorf("display(%#v) = %q, want %q", v, got, want)
		}
	}
}
