// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Proxy host defaults (issue #209).
//
// An administrator sets the values a new proxy host starts with — HSTS,
// robots.txt, compression, timeouts and so on — once, on a page that is the
// proxy host form itself in "defaults" mode. Defaults are a starting point,
// not an inheritance: they are copied into a host when it is created (the
// form is pre-filled; the REST API fills the fields a request leaves out),
// and every host keeps its own settings afterwards. Changing the defaults
// never rewrites an existing host. "Apply defaults" on the proxy host list
// copies them onto selected hosts, after showing exactly which fields change
// and with each host held to the same checks as a save of that host by its
// owner.
//
// Storage is one row of the settings table: a JSON document with a schema
// version and the fields that differ from a new host's built-in starting
// values, keyed by the ProxyHost field name. Only fields the administrator
// changed are stored, so a later release that changes a built-in starting
// value is not pinned by an old save, and "apply defaults" knows which
// fields are the defaults. A stored field this release does not know (a
// removed or renamed setting) or cannot read is ignored and listed on the
// defaults page; no defaults at all (every existing install) behaves exactly
// as before.

// settingProxyHostDefaults holds the proxyDefaultsDoc JSON.
const settingProxyHostDefaults = "proxy_host_defaults"

// proxyDefaultsSchemaVersion is the version written by this release.
// Version 1: {"version":1,"fields":{"<ProxyHost field>":<value>},...}.
const proxyDefaultsSchemaVersion = 1

// Why a ProxyHost field is not a default (shown nowhere; documents intent).
const (
	pdIdentity       = "identity: what the host answers for or where it sends traffic"
	pdPlacement      = "placement or ownership"
	pdState          = "state, not a setting"
	pdCredential     = "a credential, which must not be copied onto every host"
	pdLabel          = "a per-host label"
	pdRaw            = "raw per-host configuration"
	pdSecurityOptOut = "an admin-only, deliberate per-route security opt-out"
)

// proxyDefaultsExcluded are the ProxyHost fields that can never be a
// default. Every other string, bool or integer field can. A field added to
// ProxyHost later is a default unless it is listed here;
// TestProxyDefaultsFieldClassification makes each new field a decision.
var proxyDefaultsExcluded = map[string]string{
	"ID":                      pdIdentity,
	"Domains":                 pdIdentity,
	"ForwardScheme":           pdIdentity,
	"ForwardHost":             pdIdentity,
	"ForwardPort":             pdIdentity,
	"ExtraUpstreams":          pdIdentity,
	"AdditionalUpstreamRules": pdIdentity,
	"ProxyRedirectRules":      pdIdentity,
	"PathMatcher":             pdIdentity,
	"PathMatcherType":         pdIdentity,
	"StripPathPrefix":         pdIdentity,
	"UpstreamHostOverride":    pdIdentity,
	"UpstreamSNI":             pdIdentity,
	"HealthCheckPort":         pdIdentity,
	"HealthCheckHostOverride": pdIdentity,
	"ForceCanonicalHost":      pdIdentity,

	"ServerID":      pdPlacement,
	"OwnerID":       pdPlacement,
	"OwnerEmail":    pdPlacement,
	"CertificateID": pdPlacement,
	"NodeLocal":     pdPlacement,
	"SortOrder":     pdPlacement,
	"DNSProvider":   pdPlacement,
	"DNSZoneID":     pdPlacement,
	"DNSZoneName":   pdPlacement,
	"DNSRecordID":   pdPlacement,
	"DNSProfileID":  pdPlacement,
	"DNSSkipRecord": pdPlacement,
	"CFDNSRecordID": pdPlacement,
	"CFZoneID":      pdPlacement,
	"PBDNSRecordID": pdPlacement,
	"PBDomain":      pdPlacement,
	// Issue #179: the record type and CNAME target have a per-server
	// default of their own (Settings -> DNS); the rest is record state.
	"DNSRecordType":    pdPlacement,
	"DNSCNAMETarget":   pdPlacement,
	"DNSManagedType":   pdState,
	"DNSManagedTarget": pdState,
	"RowVersion":       pdState, // T-1168: the edit counter
	"DNSRecordProblem": pdState,

	"Enabled":                   pdState,
	"MaintenanceMode":           pdState,
	"MaintenanceMsg":            pdState,
	"MaintenanceStatusCode":     pdState,
	"MaintenanceRetryAfterSec":  pdState,
	"MaintenanceCustomHeaders":  pdState,
	"MaintenanceAllowedIPs":     pdState,
	"MaintenanceRedirectURL":    pdState,
	"MaintenanceWindowStart":    pdState,
	"MaintenanceWindowEnd":      pdState,
	"MaintenanceWindowDays":     pdState,
	"MaintenanceWindowTimezone": pdState,
	"CreatedAt":                 pdState,
	"UpdatedAt":                 pdState,
	"WAF":                       pdState,
	"Cache":                     pdState, // issue #304: profile-only, like WAF
	"GlobalStripHeaders":        pdState,

	"BasicAuthEnabled":      pdCredential,
	"BasicAuthUsers":        pdCredential,
	"BasicAuthRealm":        pdCredential,
	"APIKeyHeader":          pdCredential,
	"APIKeyValue":           pdCredential,
	"HTTPBasicAuthUpstream": pdCredential,
	"LBCookieSecret":        pdCredential,
	"HealthCheckBasicAuth":  pdCredential,

	"Notes": pdLabel,
	"Tags":  pdLabel,
	"Color": pdLabel,

	"AdvancedConfig": pdRaw,
	"Expectations":   pdRaw,

	// Excluding a route from CrowdSec must be chosen per route by an
	// administrator; as a default it would silently drop IP blocking from
	// every new host and from each host "Apply defaults" touches.
	"CrowdSecSkip": pdSecurityOptOut,

	// v2.78.2: which client certificate CA files an administrator approved
	// for the host; set by an administrator's save, never by defaults.
	"ClientAuthCAFilesApproved": pdState,
}

// proxyDefaultField is one ProxyHost field that can be a default.
type proxyDefaultField struct {
	Name  string
	index int
	kind  reflect.Kind
}

var (
	proxyDefaultFieldsOnce sync.Once
	proxyDefaultFieldList  []proxyDefaultField
	proxyDefaultFieldIndex map[string]proxyDefaultField
)

// proxyDefaultFields returns the ProxyHost fields that can be defaults, in
// struct order.
func proxyDefaultFields() []proxyDefaultField {
	proxyDefaultFieldsOnce.Do(func() {
		typ := reflect.TypeOf(models.ProxyHost{})
		proxyDefaultFieldIndex = map[string]proxyDefaultField{}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if !f.IsExported() {
				continue
			}
			if _, excluded := proxyDefaultsExcluded[f.Name]; excluded {
				continue
			}
			switch f.Type.Kind() {
			case reflect.String, reflect.Bool, reflect.Int, reflect.Int64:
			default:
				continue
			}
			pf := proxyDefaultField{Name: f.Name, index: i, kind: f.Type.Kind()}
			proxyDefaultFieldList = append(proxyDefaultFieldList, pf)
			proxyDefaultFieldIndex[f.Name] = pf
		}
	})
	return proxyDefaultFieldList
}

// proxyDefaultFieldByName returns the default-able field called name.
func proxyDefaultFieldByName(name string) (proxyDefaultField, bool) {
	proxyDefaultFields()
	f, ok := proxyDefaultFieldIndex[name]
	return f, ok
}

// get returns the field's value on p: a string, a bool or an int64.
func (f proxyDefaultField) get(p *models.ProxyHost) any {
	v := reflect.ValueOf(p).Elem().Field(f.index)
	switch f.kind {
	case reflect.String:
		return v.String()
	case reflect.Bool:
		return v.Bool()
	default:
		return v.Int()
	}
}

// set stores val (as returned by get or decode) in the field on p.
func (f proxyDefaultField) set(p *models.ProxyHost, val any) {
	v := reflect.ValueOf(p).Elem().Field(f.index)
	switch x := val.(type) {
	case string:
		v.SetString(x)
	case bool:
		v.SetBool(x)
	case int64:
		v.SetInt(x)
	}
}

// decode reads a stored JSON value for the field. ok is false when the value
// has the wrong type (a field whose type changed since it was saved).
func (f proxyDefaultField) decode(raw json.RawMessage) (any, bool) {
	switch f.kind {
	case reflect.String:
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return nil, false
		}
		return s, true
	case reflect.Bool:
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			return nil, false
		}
		return b, true
	default:
		var n int64
		if json.Unmarshal(raw, &n) != nil {
			return nil, false
		}
		return n, true
	}
}

// proxyDefaultValuesEqual compares two field values the way a save would
// see them: strings ignoring surrounding space, with an empty JSON object or
// list ("{}", "[]") equal to empty, as the form writes them for a blank list.
func proxyDefaultValuesEqual(a, b any) bool {
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		return normalizeProxyDefaultString(as) == normalizeProxyDefaultString(bs)
	}
	return a == b
}

func normalizeProxyDefaultString(s string) string {
	s = strings.TrimSpace(s)
	switch s {
	case "{}", "[]", "null":
		return ""
	}
	return s
}

// builtinNewProxyHost is the host the create form has always started from.
func builtinNewProxyHost() models.ProxyHost {
	return models.ProxyHost{Enabled: true, SSLEnabled: true, SSLForced: true, HTTP2Support: true, ForwardScheme: "http"}
}

// proxyDefaultsBaselineForm is what a browser submits for the defaults form
// rendered from builtinNewProxyHost and saved untouched (the identity fields
// are not on that form; forward_port is what the defaults handler adds).
// TestProxyDefaultsBaselineMatchesTheRenderedForm renders the real template
// and checks that this is exactly what it submits, so saving the defaults
// page without changing anything stores no defaults.
func proxyDefaultsBaselineForm() url.Values {
	return url.Values{
		"forward_port":  {"0"},
		"ssl_enabled":   {"on"},
		"ssl_forced":    {"on"},
		"http2_support": {"on"},
		// The template shows these for a field that is empty on the host.
		"cors_origins":             {"*"},
		"health_check_timeout_sec": {"5"},
	}
}

var (
	proxyDefaultsBaselineOnce sync.Once
	proxyDefaultsBaselineHost models.ProxyHost
)

// proxyDefaultsBaseline is the host parseProxyHostForm makes of the untouched
// defaults form: builtinNewProxyHost plus the values the parser fills in for
// a blank field (GET for the health check method, 30 s for its interval, "{}"
// for an empty header list, ...). A default is a field that differs from it.
func proxyDefaultsBaseline() models.ProxyHost {
	proxyDefaultsBaselineOnce.Do(func() {
		form := proxyDefaultsBaselineForm()
		r := &http.Request{Method: http.MethodPost, URL: &url.URL{}, Form: form, PostForm: form, Header: http.Header{}}
		p, err := parseProxyHostForm(r)
		if err != nil || p == nil {
			// Cannot happen with the fixed form above; fall back to the
			// built-in host so a default is still "what differs".
			log.Printf("proxy defaults: baseline form did not parse: %v", err)
			proxyDefaultsBaselineHost = builtinNewProxyHost()
			return
		}
		proxyDefaultsBaselineHost = *p
	})
	return proxyDefaultsBaselineHost
}

// proxyDefaults is the stored defaults as this release reads them.
type proxyDefaults struct {
	// Values are the defaults: field name -> string, bool or int64.
	Values map[string]any
	// Ignored are stored entries this release does not use: a field that
	// does not exist (removed or renamed since the save), that can no longer
	// be a default, or whose value has the wrong type. Saving the defaults
	// page drops them.
	Ignored []string
	// Unreadable is set when the stored document is not valid JSON.
	Unreadable bool
	Version    int
	UpdatedBy  string
	UpdatedAt  string

	// ProfileID is the default middleware profile (T-1162), 0 for none.
	// loadProxyDefaults sets it only while the profile exists: a stored ID
	// whose profile was deleted since reads as none (StaleProfileID keeps
	// it for the defaults page), so nothing ever fails on it.
	ProfileID      int64
	Profile        *models.MiddlewareProfile
	StaleProfileID int64
}

// Access to the default middleware profile (T-1162). Middleware profiles
// are global: models.MiddlewareProfile has no owner, there is no per-account
// sharing table (middleware_profile.go has only middleware_profiles and the
// proxy_host_profiles attachment), only administrators can create, edit or
// delete one (the /middleware-profiles routes are admin-only), and the host
// form lets every account, non-admins included, attach any existing profile
// (hostProfileFromForm only checks that it exists). tenant_guard.go has no
// profile rule either: what a profile adds to a non-admin's host is checked
// where the host's routes are, when the config is built and previewed. So
// the default profile is given to a host (a new one, or one "apply
// defaults" changes) on exactly the terms the host form gives any profile:
// it must still exist, and when it turns the WAF on the server's Caddy must
// have the Coraza module (wafPreflight). Nothing else is required of a
// non-admin's host, because there is nothing else the form requires.

// proxyDefaultsDoc is the stored form.
type proxyDefaultsDoc struct {
	Version   int                        `json:"version"`
	Fields    map[string]json.RawMessage `json:"fields"`
	UpdatedBy string                     `json:"updated_by,omitempty"`
	UpdatedAt string                     `json:"updated_at,omitempty"`
	// MiddlewareProfileID is the default middleware profile (T-1162).
	// Absent in documents written before it, which read as none; an older
	// release ignores it. No schema version change: it is a new optional key.
	MiddlewareProfileID int64 `json:"middleware_profile_id,omitempty"`
}

// Empty reports whether no defaults are set.
func (d proxyDefaults) Empty() bool { return len(d.Values) == 0 && d.ProfileID == 0 }

// proxyDefaultProfileField is the name the default middleware profile goes
// by among the defaults on the apply page (its field picker, the changes of
// each host and the confirmation fingerprint). It is not a ProxyHost field:
// the profile is an attachment (proxy_host_profiles), not a column.
const proxyDefaultProfileField = "MiddlewareProfile"

// Count is how many defaults are set, the middleware profile included.
func (d proxyDefaults) Count() int {
	n := len(d.Values)
	if d.ProfileID != 0 {
		n++
	}
	return n
}

// ProfileName is the default profile's name, "" for none.
func (d proxyDefaults) ProfileName() string {
	if d.Profile == nil {
		return ""
	}
	return d.Profile.Name
}

// Names returns the default fields in form order.
func (d proxyDefaults) Names() []string {
	var out []string
	for _, f := range proxyDefaultFields() {
		if _, ok := d.Values[f.Name]; ok {
			out = append(out, f.Name)
		}
	}
	return out
}

// loadProxyDefaults reads the stored defaults. A missing row, a database
// error or an unreadable document all mean "no defaults": a create is never
// blocked by them.
func loadProxyDefaults(db *sql.DB) proxyDefaults {
	d := proxyDefaults{Values: map[string]any{}}
	if db == nil {
		return d
	}
	raw, err := models.GetSetting(db, settingProxyHostDefaults)
	if err != nil {
		log.Printf("proxy defaults: read: %v", err)
		return d
	}
	if strings.TrimSpace(raw) == "" {
		return d
	}
	var doc proxyDefaultsDoc
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		log.Printf("proxy defaults: stored document is not valid JSON, ignoring it: %v", err)
		d.Unreadable = true
		return d
	}
	// A document from a newer release (a higher version) is read field by
	// field all the same: field names and value types are what both sides
	// share, and whatever this release does not know is listed as ignored.
	d.Version, d.UpdatedBy, d.UpdatedAt = doc.Version, doc.UpdatedBy, doc.UpdatedAt
	if doc.MiddlewareProfileID > 0 {
		prof, err := models.GetMiddlewareProfile(db, doc.MiddlewareProfileID)
		switch {
		case err != nil:
			log.Printf("proxy defaults: read middleware profile %d: %v", doc.MiddlewareProfileID, err)
		case prof == nil:
			// Deleted since it was made the default: none (T-1162).
			d.StaleProfileID = doc.MiddlewareProfileID
		default:
			d.ProfileID, d.Profile = prof.ID, prof
		}
	}
	for name, rawVal := range doc.Fields {
		f, ok := proxyDefaultFieldByName(name)
		if !ok {
			d.Ignored = append(d.Ignored, name)
			continue
		}
		val, ok := f.decode(rawVal)
		if !ok {
			d.Ignored = append(d.Ignored, name)
			continue
		}
		d.Values[name] = val
	}
	sort.Strings(d.Ignored)
	return d
}

// saveProxyDefaults stores values (field name -> value) as the defaults,
// with no default middleware profile; an empty set removes the row.
func saveProxyDefaults(db *sql.DB, values map[string]any, actor string) error {
	return saveProxyDefaultsWithProfile(db, values, 0, actor)
}

// saveProxyDefaultsWithProfile stores values and the default middleware
// profile (0 for none; the caller has checked that it exists). No values
// and no profile removes the row.
func saveProxyDefaultsWithProfile(db *sql.DB, values map[string]any, profileID int64, actor string) error {
	if len(values) == 0 && profileID <= 0 {
		return models.DeleteSetting(db, settingProxyHostDefaults)
	}
	if profileID < 0 {
		profileID = 0
	}
	doc := proxyDefaultsDoc{
		Version:             proxyDefaultsSchemaVersion,
		Fields:              map[string]json.RawMessage{},
		UpdatedBy:           actor,
		UpdatedAt:           time.Now().UTC().Format(time.RFC3339),
		MiddlewareProfileID: profileID,
	}
	for name, val := range values {
		if _, ok := proxyDefaultFieldByName(name); !ok {
			continue
		}
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		doc.Fields[name] = b
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return models.SetSetting(db, settingProxyHostDefaults, string(b))
}

// proxyDefaultsFromHost returns the defaults a parsed defaults form sets:
// every default-able field whose value differs from proxyDefaultsBaseline.
func proxyDefaultsFromHost(p *models.ProxyHost) map[string]any {
	base := proxyDefaultsBaseline()
	out := map[string]any{}
	for _, f := range proxyDefaultFields() {
		v := f.get(p)
		if !proxyDefaultValuesEqual(v, f.get(&base)) {
			out[f.Name] = v
		}
	}
	return out
}

// applyProxyDefaults copies the defaults onto p, except the fields in skip.
// It returns the names of the fields it set.
func applyProxyDefaults(p *models.ProxyHost, d proxyDefaults, skip map[string]bool) []string {
	var set []string
	for _, f := range proxyDefaultFields() {
		val, ok := d.Values[f.Name]
		if !ok || skip[f.Name] {
			continue
		}
		f.set(p, val)
		set = append(set, f.Name)
	}
	return set
}

// newProxyHostFromDefaults is the host a new-host form for cu starts from:
// the built-in starting values with the defaults on top. For a non-admin the
// buffering and per-host rate limit fields are brought within the account
// limits (as such a host is deployed), so the pre-filled form passes the
// same save checks as anything the account types itself.
func newProxyHostFromDefaults(d proxyDefaults, cu *models.User) models.ProxyHost {
	p := builtinNewProxyHost()
	if len(applyProxyDefaults(&p, d, nil)) > 0 && !isAdminUser(cu) {
		p = clampTenantProxyBuffers(clampTenantPerHostRateLimit(p))
	}
	approveDefaultClientAuthCA(&p, d.clientAuthCAFiles()) // v2.78.2: the form shows them to a non-admin
	return p
}

// --- display ---------------------------------------------------------------

// proxyDefaultRow is one default as the defaults and apply pages show it.
type proxyDefaultRow struct {
	Field string
	Label string
	Value string
}

// Rows lists the defaults in form order with readable labels and values.
func (d proxyDefaults) Rows() []proxyDefaultRow {
	var out []proxyDefaultRow
	if d.Profile != nil {
		out = append(out, proxyDefaultRow{Field: proxyDefaultProfileField, Label: proxyFieldLabel(proxyDefaultProfileField), Value: d.Profile.Name})
	}
	for _, name := range d.Names() {
		out = append(out, proxyDefaultRow{Field: name, Label: proxyFieldLabel(name), Value: proxyDefaultDisplay(d.Values[name])})
	}
	return out
}

// proxyDefaultDisplay renders a field value for a summary line.
func proxyDefaultDisplay(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "on"
		}
		return "off"
	case int64:
		return fmt.Sprintf("%d", x)
	case string:
		s := normalizeProxyDefaultString(x)
		if s == "" {
			return "(empty)"
		}
		s = strings.Join(strings.Fields(s), " ")
		if r := []rune(s); len(r) > 90 {
			s = string(r[:90]) + "…"
		}
		return s
	}
	return fmt.Sprint(v)
}

// proxyFieldLabelOverrides are labels the generic rule reads badly.
var proxyFieldLabelOverrides = map[string]string{
	proxyDefaultProfileField: "Middleware profile",
	"UpstreamTLSCAPEMFile":   "Upstream TLS CA PEM file",
	"UpstreamTLSCAPEMInline": "Upstream TLS CA PEM (inline)",
}

// proxyFieldLabel turns a ProxyHost field name into a readable label:
// "HSTSMaxAgeSec" -> "HSTS max age (s)", "AddXForwardedHost" -> "Add X
// forwarded host", "H2CEnabled" -> "H2C enabled".
func proxyFieldLabel(name string) string {
	if l, ok := proxyFieldLabelOverrides[name]; ok {
		return l
	}
	runes := []rune(name)
	var words []string
	start := 0
	for i := 1; i < len(runes); i++ {
		prev, cur := runes[i-1], runes[i]
		nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
		boundary := unicode.IsUpper(cur) &&
			(unicode.IsLower(prev) || ((unicode.IsUpper(prev) || unicode.IsDigit(prev)) && nextLower))
		if boundary {
			words = append(words, string(runes[start:i]))
			start = i
		}
	}
	words = append(words, string(runes[start:]))
	if n := len(words); n > 1 {
		switch words[n-1] {
		case "Sec":
			words[n-1] = "(s)"
		case "MS":
			words[n-1] = "(ms)"
		case "KB":
			words[n-1] = "(KB)"
		case "MB":
			words[n-1] = "(MB)"
		}
	}
	for i, w := range words {
		if i == 0 || strings.HasPrefix(w, "(") || w == strings.ToUpper(w) {
			continue // first word, a unit, or an acronym (HSTS, TLS, X)
		}
		words[i] = strings.ToLower(w)
	}
	return strings.Join(words, " ")
}
