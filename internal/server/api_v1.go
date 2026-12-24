// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
	"github.com/go-chi/chi/v5"
)

// ─── REST JSON API v1 ─────────────────────────────────────────────────────────
//
// All endpoints are under /api/v1/ and live inside the requireAuth middleware
// group, so both session cookies and Bearer API tokens are accepted.
// Write endpoints (POST/PUT/DELETE) additionally require a write-scoped token
// or an admin/write role — the requireWrite middleware enforces that at the
// chi group level.

// GET /api/v1/servers
func (s *Server) apiV1ListServers(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	servers, err := models.ListCaddyServers(s.DB)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(servers))
	for _, srv := range servers {
		var lastContactAt any
		if srv.LastContactAt.Valid {
			lastContactAt = srv.LastContactAt.Time.UTC()
		}
		entry := map[string]any{
			"id":              srv.ID,
			"name":            srv.Name,
			"type":            srv.Type,
			"status":          srv.Status,
			"version":         srv.Version,
			"tags":            srv.TagList(),
			"last_contact_at": lastContactAt,
		}
		// v2.57.1: a node's admin URL is the address of its admin API. Handing
		// every node's to any account gave a tenant the exact targets for an
		// upstream-guard bypass attempt (and SECURITY.md says it is not exposed).
		if isAdminUser(cu) {
			entry["admin_url"] = srv.AdminURL
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, out)
}

// proxyHostSaveStatus is the HTTP status for a failed UpdateProxyHost: 409
// when another edit landed first (T-1168), 500 otherwise.
func proxyHostSaveStatus(err error) int {
	if errors.Is(err, models.ErrProxyHostChanged) {
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// apiProxyHostMaxBody caps a proxy host create or update request's body
// (1 MiB; update since T-1168).
const apiProxyHostMaxBody = 1 << 20

// apiProxyHostInput is the JSON request body for create / update.
type apiProxyHostInput struct {
	Domains                string `json:"domains"`
	ForwardScheme          string `json:"forward_scheme"`
	ForwardHost            string `json:"forward_host"`
	ForwardPort            int    `json:"forward_port"`
	WebsocketSupport       bool   `json:"websocket_support"`
	BlockCommonExploits    bool   `json:"block_common_exploits"`
	SSLEnabled             bool   `json:"ssl_enabled"`
	SSLForced              bool   `json:"ssl_forced"`
	HTTP2Support           bool   `json:"http2_support"`
	Enabled                bool   `json:"enabled"`
	CertificateID          int64  `json:"certificate_id"`
	BasicAuthEnabled       bool   `json:"basicauth_enabled"`
	AccessList             string `json:"access_list"`
	IPBlocklist            string `json:"ip_blocklist"`
	ExtraUpstreams         string `json:"extra_upstreams"`
	CompressionEnabled     bool   `json:"compression_enabled"`
	SecurityHeadersEnabled bool   `json:"security_headers_enabled"`
	TLSMinVersion          string `json:"tls_min_version"`
	// v2.64.0 (discussion #137): client certificate authentication (mTLS).
	// On PATCH, "off" clears the mode — an empty string leaves it unchanged
	// like every other field in this struct.
	ClientAuthMode    string `json:"client_auth_mode"`
	ClientAuthCAFiles string `json:"client_auth_ca_files"`
	// ClientAuthCAApprove (v2.78.2): an administrator's update approves an
	// unchanged, unapproved CA file list only when this is true.
	ClientAuthCAApprove    bool   `json:"client_auth_ca_approve"`
	MaintenanceMode        bool   `json:"maintenance_mode"`
	MaintenanceMsg         string `json:"maintenance_msg"`
	MaxRequestBodyMB       int    `json:"max_request_body_mb"`
	StickySessions         bool   `json:"sticky_sessions"`
	LBPolicy               string `json:"lb_policy"`
	UpstreamTimeoutSec     int    `json:"upstream_timeout_sec"`
	CORSEnabled            bool   `json:"cors_enabled"`
	CORSOrigins            string `json:"cors_origins"`
	HealthCheckURI         string `json:"health_check_uri"`
	HealthCheckIntervalSec int    `json:"health_check_interval_sec"`
	HealthCheckMethod      string `json:"health_check_method"`
	KeepaliveConns         int    `json:"keepalive_conns"`
	Tags                   string `json:"tags"`
	Notes                  string `json:"notes"`
	DisableAccessLog       bool   `json:"disable_access_log"`
	AddRequestID           bool   `json:"add_request_id"`
	StripRespHeaders       string `json:"strip_resp_headers"`
	BlockedAgents          string `json:"blocked_agents"`
	UpstreamSNI            string `json:"upstream_sni"`
	HSTSPreload            bool   `json:"hsts_preload"`
	MaxConnsPerHost        int    `json:"max_conns_per_host"`
	UpstreamRetries        int    `json:"upstream_retries"`
	ForceHTTP1             bool   `json:"force_http1"`
	ProxyProtocol          string `json:"proxy_protocol"`
	// ApplyDefaults (issue #209, create only): false creates the host from
	// the request alone; absent or true fills every field the request does
	// not send with the proxy host defaults.
	ApplyDefaults *bool `json:"apply_defaults,omitempty"`
	// MiddlewareProfileID (T-1162, create only) attaches a middleware
	// profile; 0 is none. Absent, the default middleware profile is used
	// unless apply_defaults is false.
	MiddlewareProfileID *int64 `json:"middleware_profile_id,omitempty"`
	// RowVersion (T-1168, update only, optional): the row_version the client
	// read. When sent and the host has been edited since, the update is
	// refused with 409 instead of overwriting that edit.
	RowVersion *int64 `json:"row_version,omitempty"`
}

// proxyHostToAPIMap converts a ProxyHost to a JSON-serialisable map.
func proxyHostToAPIMap(p *models.ProxyHost) map[string]any {
	return map[string]any{
		"id":                        p.ID,
		"server_id":                 p.ServerID,
		"domains":                   p.Domains,
		"forward_scheme":            p.ForwardScheme,
		"forward_host":              p.ForwardHost,
		"forward_port":              p.ForwardPort,
		"websocket_support":         p.WebsocketSupport,
		"block_common_exploits":     p.BlockCommonExploits,
		"ssl_enabled":               p.SSLEnabled,
		"ssl_forced":                p.SSLForced,
		"http2_support":             p.HTTP2Support,
		"enabled":                   p.Enabled,
		"certificate_id":            p.CertificateID,
		"basicauth_enabled":         p.BasicAuthEnabled,
		"access_list":               p.AccessList,
		"ip_blocklist":              p.IPBlocklist,
		"extra_upstreams":           p.ExtraUpstreams,
		"compression_enabled":       p.CompressionEnabled,
		"security_headers_enabled":  p.SecurityHeadersEnabled,
		"tls_min_version":           p.TLSMinVersion,
		"client_auth_mode":          p.ClientAuthMode,
		"client_auth_ca_files":      p.ClientAuthCAFiles,
		"client_auth_ca_approved":   p.ClientAuthCAFilesApprovedMatch(), // v2.78.2
		"maintenance_mode":          p.MaintenanceMode,
		"maintenance_msg":           p.MaintenanceMsg,
		"max_request_body_mb":       p.MaxRequestBodyMB,
		"sticky_sessions":           p.StickySessions,
		"lb_policy":                 p.LBPolicy,
		"upstream_timeout_sec":      p.UpstreamTimeoutSec,
		"cors_enabled":              p.CORSEnabled,
		"cors_origins":              p.CORSOrigins,
		"health_check_uri":          p.HealthCheckURI,
		"health_check_interval_sec": p.HealthCheckIntervalSec,
		"health_check_method":       p.HealthCheckMethod,
		"keepalive_conns":           p.KeepaliveConns,
		"tags":                      p.Tags,
		"notes":                     p.Notes,
		"disable_access_log":        p.DisableAccessLog,
		"add_request_id":            p.AddRequestID,
		"strip_resp_headers":        p.StripRespHeaders,
		"blocked_agents":            p.BlockedAgents,
		"upstream_sni":              p.UpstreamSNI,
		"hsts_preload":              p.HSTSPreload,
		"max_conns_per_host":        p.MaxConnsPerHost,
		"upstream_retries":          p.UpstreamRetries,
		"force_http1":               p.ForceHTTP1,
		"proxy_protocol":            p.ProxyProtocol,
		"owner_email":               p.OwnerEmail,
		"created_at":                p.CreatedAt,
		"updated_at":                p.UpdatedAt,
		// Issue #183: read-only here; set in the form.
		"crowdsec_skip":  p.CrowdSecSkip,
		"appsec_enabled": p.AppSecEnabled,
		"row_version":    p.RowVersion, // T-1168
	}
}

// writeJSON is a convenience wrapper that sets Content-Type and encodes v as JSON.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// syncSavedAPI runs after the database change. On a version conflict,
// tell callers the row was saved so they do not replay the request.
// createdID is the new row's id, for a create. Other sync failures retain the
// existing offline editing behavior.
func (s *Server) syncSavedAPI(w http.ResponseWriter, serverID int64, forceTLS, allowEmpty bool, createdID ...int64) bool {
	err := s.syncCaddyOpts(serverID, forceTLS, allowEmpty)
	if configVersionError(err) {
		body := map[string]any{"error": "Your changes were saved in CaddyUI, but synchronization stopped. " + configConflictReason(err).Error(), "saved": true}
		if len(createdID) == 1 {
			body["id"] = createdID[0]
		}
		writeJSON(w, http.StatusConflict, body)
		return false
	}
	if err != nil {
		log.Printf("API sync(server=%d, forceTLS=%v): %v", serverID, forceTLS, err)
	}
	return true
}

// validateClientAuthInput rejects a client-certificate (mTLS) configuration
// that Caddy would accept but that could not admit anyone: an unknown mode,
// or a verifying mode with no trusted CA to verify against.
//
// v2.64.0 (discussion #137).
func validateClientAuthInput(mode, caFiles string) error {
	if !models.ValidClientAuthMode(mode) {
		return fmt.Errorf("client_auth_mode %q is not valid: use request, require, verify_if_given, require_and_verify, or off", mode)
	}
	if models.ClientAuthModeVerifies(mode) && strings.TrimSpace(caFiles) == "" {
		return fmt.Errorf("client_auth_mode %q verifies the client certificate, so client_auth_ca_files must list at least one trusted CA certificate file", mode)
	}
	return nil
}

// GET /api/v1/proxy-hosts
func (s *Server) apiV1ListProxyHosts(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	serverID := s.currentServerID(r)
	hosts, err := models.ListProxyHosts(s.DB, serverID, cu.ID, cu.IsAdmin, nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(hosts))
	for i := range hosts {
		out = append(out, proxyHostToAPIMap(&hosts[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/proxy-hosts/{id}
func (s *Server) apiV1GetProxyHost(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	ph, err := models.GetProxyHost(s.DB, id)
	if err != nil || ph == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(cu, ph.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, proxyHostToAPIMap(ph))
}

// POST /api/v1/proxy-hosts
func (s *Server) apiV1CreateProxyHost(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// Issue #209: the body is kept to tell which fields the request sent
	// (the proxy host defaults fill the others). A proxy host is a few KB
	// of JSON; more than apiProxyHostMaxBody is refused, not buffered.
	body, err := io.ReadAll(io.LimitReader(r.Body, apiProxyHostMaxBody+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(body) > apiProxyHostMaxBody {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	var inp apiProxyHostInput
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&inp); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if inp.Domains == "" || inp.ForwardHost == "" || inp.ForwardPort == 0 {
		writeJSONError(w, http.StatusBadRequest, "domains, forward_host, and forward_port are required")
		return
	}
	if inp.ForwardScheme == "" {
		inp.ForwardScheme = "http"
	}
	if inp.HealthCheckMethod == "" {
		inp.HealthCheckMethod = "GET"
	}
	if err := validateClientAuthInput(inp.ClientAuthMode, inp.ClientAuthCAFiles); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ph := &models.ProxyHost{
		Domains: inp.Domains, ForwardScheme: inp.ForwardScheme,
		ForwardHost: inp.ForwardHost, ForwardPort: inp.ForwardPort,
		WebsocketSupport: inp.WebsocketSupport, BlockCommonExploits: inp.BlockCommonExploits,
		SSLEnabled: inp.SSLEnabled, SSLForced: inp.SSLForced, HTTP2Support: inp.HTTP2Support,
		Enabled: inp.Enabled, CertificateID: inp.CertificateID,
		BasicAuthEnabled: inp.BasicAuthEnabled, BasicAuthUsers: "[]",
		AccessList: inp.AccessList, IPBlocklist: inp.IPBlocklist,
		ExtraUpstreams: func() string {
			if inp.ExtraUpstreams == "" {
				return "[]"
			}
			return inp.ExtraUpstreams
		}(),
		CompressionEnabled: inp.CompressionEnabled, SecurityHeadersEnabled: inp.SecurityHeadersEnabled,
		TLSMinVersion:     inp.TLSMinVersion,
		ClientAuthMode:    inp.ClientAuthMode,
		ClientAuthCAFiles: inp.ClientAuthCAFiles,
		MaintenanceMode:   inp.MaintenanceMode, MaintenanceMsg: inp.MaintenanceMsg,
		MaxRequestBodyMB: inp.MaxRequestBodyMB, StickySessions: inp.StickySessions,
		LBPolicy: inp.LBPolicy, UpstreamTimeoutSec: inp.UpstreamTimeoutSec,
		CORSEnabled: inp.CORSEnabled, CORSOrigins: func() string {
			if inp.CORSOrigins == "" {
				return "*"
			}
			return inp.CORSOrigins
		}(),
		HealthCheckURI: inp.HealthCheckURI, HealthCheckIntervalSec: func() int {
			if inp.HealthCheckIntervalSec <= 0 {
				return 30
			}
			return inp.HealthCheckIntervalSec
		}(),
		HealthCheckMethod: inp.HealthCheckMethod, KeepaliveConns: inp.KeepaliveConns,
		Tags: inp.Tags, Notes: inp.Notes,
		DisableAccessLog: inp.DisableAccessLog, AddRequestID: inp.AddRequestID,
		StripRespHeaders: inp.StripRespHeaders, BlockedAgents: inp.BlockedAgents,
		UpstreamSNI: inp.UpstreamSNI, HSTSPreload: inp.HSTSPreload,
		MaxConnsPerHost: inp.MaxConnsPerHost, UpstreamRetries: inp.UpstreamRetries,
		ForceHTTP1: inp.ForceHTTP1, ProxyProtocol: inp.ProxyProtocol,
		BasicAuthRealm: "Restricted", CustomReqHeaders: "{}", CustomRespHeaders: "{}",
		URLRewrites: "[]",
	}
	// Issue #209: the fields the proxy host defaults filled. A validation
	// error below names them (apiDefaultsHint), as the caller did not send
	// those values.
	var defaulted []string
	if inp.ApplyDefaults == nil || *inp.ApplyDefaults {
		defaulted = s.applyProxyDefaultsForAPI(ph, cu, body)
		// A default can supply the client certificate mode or its CA files,
		// so the pair is checked again; without defaults the request's own
		// pair was checked above.
		if err := validateClientAuthInput(ph.ClientAuthMode, ph.ClientAuthCAFiles); err != nil {
			writeJSONError(w, http.StatusBadRequest, apiDefaultsHint(err.Error(), defaulted))
			return
		}
	}
	// T-1162: the middleware profile. One the request names must exist;
	// with none named, the default profile (if it still exists) is used,
	// the same as the create form preselects it. Profiles are global and any
	// account may attach any of them (see proxyDefaults.ProfileID), so the
	// only checks are those of the form: it exists, and a WAF needs Coraza.
	var profileID int64
	if inp.MiddlewareProfileID != nil {
		profileID = *inp.MiddlewareProfileID
		if profileID < 0 {
			writeJSONError(w, http.StatusBadRequest, "middleware_profile_id must be 0 (none) or a profile ID")
			return
		}
		if profileID > 0 {
			if prof, _ := models.GetMiddlewareProfile(s.DB, profileID); prof == nil {
				writeJSONError(w, http.StatusBadRequest, "middleware_profile_id: no such middleware profile")
				return
			}
		}
	} else if inp.ApplyDefaults == nil || *inp.ApplyDefaults {
		if d := loadProxyDefaults(s.DB); d.ProfileID != 0 {
			profileID = d.ProfileID
			defaulted = append(defaulted, "middleware_profile_id")
		}
	}
	if profileID > 0 && s.profileWAFOn(profileID) {
		if msg := s.wafPreflight([]int64{s.currentServerID(r)}); msg != "" {
			writeJSONError(w, http.StatusBadRequest, apiDefaultsHint(msg, defaulted))
			return
		}
	}
	// SSRF guard (GHSA-r4wm-rgc5-q834): non-admins may not point an upstream at
	// loopback/link-local/internal management addresses (e.g. the Caddy admin API).
	if msg := s.pathMatcherError(r, ph); msg != "" { // T-1010
		writeJSONError(w, http.StatusBadRequest, apiDefaultsHint(msg, defaulted))
		return
	}
	s.prepareClientAuthCAApproval(cu, ph, nil, false) // v2.78.2
	if msg := s.validateProxyUpstreamsForUser(cu, ph); msg != "" {
		writeJSONError(w, http.StatusForbidden, apiDefaultsHint(msg, defaulted))
		return
	}
	serverID := s.currentServerID(r)
	ownerID := cu.ID
	if cu.IsAdmin {
		ownerID = 0
	}
	// v2.57.1: the UI refuses a domain another host or redirect already holds
	// on this server; this path did not. Caddy keeps the first matching route
	// and the newest row sorts first, so a duplicate silently hijacked the
	// existing host's traffic.
	if conflict, err := models.DomainsConflict(s.DB, serverID, ph.DomainList(), 0, 0); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not validate domains: "+err.Error())
		return
	} else if conflict != "" {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("domain %q is already in use by another proxy or redirect on this server", conflict))
		return
	}
	if msg := s.tenantDomainClaimProblem(cu, serverID, claimProxy, 0, ph.DomainList()); msg != "" {
		writeJSONError(w, http.StatusConflict, msg)
		return
	}
	// T-1103: as the form does (and the raw-route API since T-1079), a
	// non-admin's host is tried on Caddy before it is stored.
	resync, msg := s.apiProxyHostPreviewProfile(r, cu, serverID, ph, profileID) // T-1181: with its profile
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, apiDefaultsHint(msg, defaulted))
		return
	}
	defer resync.unlessSynced()
	newID, err := models.CreateProxyHost(s.DB, serverID, ownerID, ph)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ph.ID = newID
	ph.ServerID = serverID
	if err := s.recordClientAuthCAApproval(newID, ph, ""); err != nil { // v2.78.2
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	profileAttached := false
	if profileID > 0 {
		if err := models.SetProxyHostProfile(s.DB, newID, profileID); err != nil {
			// The host exists; report it without the profile rather than claim one.
			log.Printf("api create proxy host %d: middleware profile: %v", newID, err)
			defaulted = removeString(defaulted, "middleware_profile_id")
		} else {
			profileAttached = true
		}
	}
	_ = models.LogActivity(s.DB, serverID, cu.Email, "proxy_create", fmt.Sprintf("proxy:%d", newID), ph.Domains, true)
	resync.synced()
	if !s.syncSavedAPI(w, serverID, false, false, newID) {
		return
	}
	created, _ := models.GetProxyHost(s.DB, newID)
	if created == nil {
		created = ph
	}
	out := proxyHostToAPIMap(created)
	if profileAttached {
		out["middleware_profile_id"] = profileID
	}
	if len(defaulted) > 0 {
		// Issue #209: which fields came from the proxy host defaults, by
		// the API's JSON keys (apiProxyFieldKey). Absent when none did.
		out["defaults_applied"] = defaulted
	}
	writeJSON(w, http.StatusCreated, out)
}

// PUT /api/v1/proxy-hosts/{id}
func (s *Server) apiV1UpdateProxyHost(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetProxyHost(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(cu, existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	// T-1168: the same 1 MiB cap as create.
	var inp apiProxyHostInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, apiProxyHostMaxBody)).Decode(&inp); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if inp.RowVersion != nil && *inp.RowVersion != existing.RowVersion {
		writeJSONError(w, http.StatusConflict, models.ErrProxyHostChanged.Error())
		return
	}
	stored := *existing // issue #183: the row before this update
	// Merge: any field not supplied keeps the existing value.
	if inp.Domains != "" {
		existing.Domains = inp.Domains
	}
	if inp.ForwardScheme != "" {
		existing.ForwardScheme = inp.ForwardScheme
	}
	if inp.ForwardHost != "" {
		existing.ForwardHost = inp.ForwardHost
	}
	if inp.ForwardPort != 0 {
		existing.ForwardPort = inp.ForwardPort
	}
	if inp.CertificateID != 0 {
		existing.CertificateID = inp.CertificateID
	}
	if inp.TLSMinVersion != "" {
		existing.TLSMinVersion = inp.TLSMinVersion
	}
	// v2.64.0 (discussion #137): client certificate authentication. An
	// omitted field means "leave unchanged" throughout this handler, so
	// mTLS is switched off with the explicit mode "off" rather than "".
	if inp.ClientAuthMode != "" {
		if inp.ClientAuthMode == "off" {
			existing.ClientAuthMode, existing.ClientAuthCAFiles = "", ""
		} else {
			existing.ClientAuthMode = inp.ClientAuthMode
		}
	}
	if inp.ClientAuthCAFiles != "" && existing.ClientAuthMode != "" {
		existing.ClientAuthCAFiles = inp.ClientAuthCAFiles
	}
	if err := validateClientAuthInput(existing.ClientAuthMode, existing.ClientAuthCAFiles); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if inp.MaintenanceMsg != "" {
		existing.MaintenanceMsg = inp.MaintenanceMsg
	}
	if inp.MaxRequestBodyMB != 0 {
		existing.MaxRequestBodyMB = inp.MaxRequestBodyMB
	}
	if inp.UpstreamTimeoutSec != 0 {
		existing.UpstreamTimeoutSec = inp.UpstreamTimeoutSec
	}
	if inp.CORSOrigins != "" {
		existing.CORSOrigins = inp.CORSOrigins
	}
	if inp.HealthCheckURI != "" {
		existing.HealthCheckURI = inp.HealthCheckURI
	}
	if inp.HealthCheckIntervalSec != 0 {
		existing.HealthCheckIntervalSec = inp.HealthCheckIntervalSec
	}
	if inp.HealthCheckMethod != "" {
		existing.HealthCheckMethod = inp.HealthCheckMethod
	}
	if inp.KeepaliveConns != 0 {
		existing.KeepaliveConns = inp.KeepaliveConns
	}
	if inp.StripRespHeaders != "" {
		existing.StripRespHeaders = inp.StripRespHeaders
	}
	if inp.BlockedAgents != "" {
		existing.BlockedAgents = inp.BlockedAgents
	}
	if inp.UpstreamSNI != "" {
		existing.UpstreamSNI = inp.UpstreamSNI
	}
	if inp.MaxConnsPerHost != 0 {
		existing.MaxConnsPerHost = inp.MaxConnsPerHost
	}
	if inp.UpstreamRetries != 0 {
		existing.UpstreamRetries = inp.UpstreamRetries
	}
	if inp.ProxyProtocol != "" {
		existing.ProxyProtocol = inp.ProxyProtocol
	}
	if inp.ExtraUpstreams != "" {
		existing.ExtraUpstreams = inp.ExtraUpstreams
	}
	existing.WebsocketSupport = inp.WebsocketSupport
	existing.BlockCommonExploits = inp.BlockCommonExploits
	existing.SSLEnabled = inp.SSLEnabled
	existing.SSLForced = inp.SSLForced
	existing.HTTP2Support = inp.HTTP2Support
	existing.Enabled = inp.Enabled
	existing.BasicAuthEnabled = inp.BasicAuthEnabled
	existing.CompressionEnabled = inp.CompressionEnabled
	existing.SecurityHeadersEnabled = inp.SecurityHeadersEnabled
	existing.MaintenanceMode = inp.MaintenanceMode
	existing.StickySessions = inp.StickySessions
	existing.CORSEnabled = inp.CORSEnabled
	existing.DisableAccessLog = inp.DisableAccessLog
	existing.AddRequestID = inp.AddRequestID
	existing.HSTSPreload = inp.HSTSPreload
	existing.ForceHTTP1 = inp.ForceHTTP1
	if inp.Tags != "" {
		existing.Tags = inp.Tags
	}
	if inp.Notes != "" {
		existing.Notes = inp.Notes
	}
	if inp.AccessList != "" {
		existing.AccessList = inp.AccessList
	}
	if inp.IPBlocklist != "" {
		existing.IPBlocklist = inp.IPBlocklist
	}
	if inp.LBPolicy != "" {
		existing.LBPolicy = inp.LBPolicy
	}
	// SSRF guard (GHSA-r4wm-rgc5-q834): re-validate the merged upstreams so a
	// non-admin can't edit an existing host to target an internal address.
	if msg := s.pathMatcherError(r, existing); msg != "" { // T-1010
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	s.prepareClientAuthCAApproval(cu, existing, &stored, inp.ClientAuthCAApprove) // v2.78.2
	if msg := s.validateProxyUpstreamsForUser(cu, existing); msg != "" {
		writeJSONError(w, http.StatusForbidden, msg)
		return
	}
	if conflict, err := models.DomainsConflict(s.DB, existing.ServerID, existing.DomainList(), existing.ID, 0); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not validate domains: "+err.Error())
		return
	} else if conflict != "" {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("domain %q is already in use by another proxy or redirect on this server", conflict))
		return
	}
	if msg := s.tenantDomainClaimProblem(cu, existing.ServerID, claimProxy, existing.ID, existing.DomainList()); msg != "" {
		writeJSONError(w, http.StatusConflict, msg)
		return
	}
	// Issue #183: the API does not set the exclusion; a non-admin's update
	// that changes the domains removes it (crowdSecSkipOnSave), before the
	// preview, which is applied.
	var skipDropped bool
	existing.CrowdSecSkip, skipDropped = crowdSecSkipOnSave(cu, nil, stored.CrowdSecSkip, proxyCrowdSecScopeChanged(&stored, existing))
	resync, msg := s.apiProxyHostPreview(r, cu, existing.ServerID, existing) // T-1103
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	defer resync.unlessSynced()
	// Issue #183: cleared before the route changes (clearCrowdSecSkipFirst).
	if err := clearCrowdSecSkipFirst(s.DB, models.SetProxyHostCrowdSecSkip, existing.ID, stored.CrowdSecSkip, existing.CrowdSecSkip); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := models.UpdateProxyHost(s.DB, existing); err != nil {
		writeJSONError(w, proxyHostSaveStatus(err), err.Error())
		return
	}
	if err := s.recordClientAuthCAApproval(existing.ID, existing, stored.ClientAuthCAFilesApproved); err != nil { // v2.78.2
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = models.LogActivity(s.DB, existing.ServerID, s.currentUserEmail(r), "proxy_update", fmt.Sprintf("proxy:%d", id), existing.Domains, true)
	resync.synced()
	if !s.syncSavedAPI(w, existing.ServerID, existing.CertificateID != 0, false) {
		return
	}
	updated, _ := models.GetProxyHost(s.DB, id)
	if updated == nil {
		updated = existing
	}
	out := proxyHostToAPIMap(updated)
	if skipDropped {
		out["crowdsec_exclusion_removed"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /api/v1/proxy-hosts/{id}
func (s *Server) apiV1DeleteProxyHost(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	ph, err := models.GetProxyHost(s.DB, id)
	if err != nil || ph == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(cu, ph.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	if ph.DNSRecordID != "" {
		s.dnsDeleteRecordsOfRow(ph.ServerID, s.currentUserEmail(r), fmt.Sprintf("proxy:%d", id), ph.Domains,
			ph.DNSProvider, ph.DNSProfileID, ph.DNSZoneID, ph.DNSZoneName, ph.DNSRecordID, s.managedDNSContentOf(ph, ph.ServerID))
	}
	note := s.noteFleetDeletion(models.FleetResourceProxy, id, ph.Domains)
	if err := models.DeleteProxyHost(s.DB, id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.forgetLocalAddr(id) // T-1018
	_ = models.LogActivity(s.DB, ph.ServerID, s.currentUserEmail(r), "proxy_delete", fmt.Sprintf("proxy:%d", id), ph.Domains, true)
	s.propagateNotedDeletion(s.currentUserEmail(r), note) // v2.59.0 (issue #120)
	if !s.syncSavedAPI(w, ph.ServerID, false, true) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// POST /api/v1/proxy-hosts/{id}/toggle
func (s *Server) apiV1ToggleProxyHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	ph, err := models.GetProxyHost(s.DB, id)
	if err != nil || ph == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), ph.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	resync := &previewResync{done: true}
	if !ph.Enabled {
		if msg := s.tenantDomainClaimProblem(s.currentUser(r), ph.ServerID, claimProxy, ph.ID, ph.DomainList()); msg != "" {
			writeJSONError(w, http.StatusConflict, msg)
			return
		}
		// T-1103: switching a non-admin's host on is tried on Caddy first.
		// Switching off only removes routes and is not previewed.
		on := *ph
		on.Enabled = true
		var msg string
		if resync, msg = s.apiProxyHostPreview(r, s.currentUser(r), ph.ServerID, &on); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
	}
	defer resync.unlessSynced()
	ph.Enabled = !ph.Enabled
	if err := models.UpdateProxyHost(s.DB, ph); err != nil {
		writeJSONError(w, proxyHostSaveStatus(err), err.Error())
		return
	}
	resync.synced()
	if !s.syncSavedAPI(w, ph.ServerID, false, false) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": ph.Enabled})
}

// POST /api/v1/proxy-hosts/{id}/maintenance
func (s *Server) apiV1ToggleMaintenanceProxyHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	ph, err := models.GetProxyHost(s.DB, id)
	if err != nil || ph == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), ph.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	// Accept optional JSON body {"maintenance": true/false}; default = toggle.
	var body struct {
		Maintenance *bool `json:"maintenance"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body)
	want := !ph.MaintenanceMode
	if body.Maintenance != nil {
		want = *body.Maintenance
	}
	// T-1115: a non-admin's change is tried on Caddy first, as an enable is
	// (T-1103). Both directions change what the host serves: switching off
	// restores the host's own routes, switching on adds the 503 handler with
	// its custom headers. A disabled host or an unchanged flag deploys
	// nothing new and is not previewed.
	resync := &previewResync{done: true}
	if ph.Enabled && want != ph.MaintenanceMode {
		next := *ph
		next.MaintenanceMode = want
		var msg string
		if resync, msg = s.apiProxyHostPreview(r, s.currentUser(r), ph.ServerID, &next); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
	}
	defer resync.unlessSynced()
	ph.MaintenanceMode = want
	if err := models.UpdateProxyHost(s.DB, ph); err != nil {
		writeJSONError(w, proxyHostSaveStatus(err), err.Error())
		return
	}
	resync.synced()
	if !s.syncSavedAPI(w, ph.ServerID, false, false) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "maintenance_mode": ph.MaintenanceMode})
}

// ─── Redirection Host REST API ────────────────────────────────────────────────

func redirectionHostToAPIMap(r *models.RedirectionHost) map[string]any {
	return map[string]any{
		"id":                r.ID,
		"domains":           r.Domains,
		"forward_scheme":    r.ForwardScheme,
		"forward_domain":    r.ForwardDomain,
		"forward_http_code": r.ForwardHTTPCode,
		"preserve_path":     r.PreservePath,
		"ssl_enabled":       r.SSLEnabled,
		"ssl_forced":        r.SSLForced,
		"enabled":           r.Enabled,
		"certificate_id":    r.CertificateID,
		"tags":              r.Tags,
		"notes":             r.Notes,
		"owner_email":       r.OwnerEmail,
		"created_at":        r.CreatedAt,
		"updated_at":        r.UpdatedAt,
		// Issue #183: read-only here; set in the form.
		"crowdsec_skip":  r.CrowdSecSkip,
		"appsec_enabled": r.AppSecEnabled,
	}
}

// GET /api/v1/redirection-hosts
func (s *Server) apiV1ListRedirectionHosts(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	hosts, err := models.ListRedirectionHosts(s.DB, s.currentServerID(r), cu.ID, cu.IsAdmin, nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(hosts))
	for i := range hosts {
		out = append(out, redirectionHostToAPIMap(&hosts[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/redirection-hosts/{id}
func (s *Server) apiV1GetRedirectionHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	rh, err := models.GetRedirectionHost(s.DB, id)
	if err != nil || rh == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), rh.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, redirectionHostToAPIMap(rh))
}

// POST /api/v1/redirection-hosts
func (s *Server) apiV1CreateRedirectionHost(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var inp struct {
		Domains         string `json:"domains"`
		ForwardScheme   string `json:"forward_scheme"`
		ForwardDomain   string `json:"forward_domain"`
		ForwardHTTPCode int    `json:"forward_http_code"`
		PreservePath    bool   `json:"preserve_path"`
		SSLEnabled      bool   `json:"ssl_enabled"`
		SSLForced       bool   `json:"ssl_forced"`
		Enabled         bool   `json:"enabled"`
		CertificateID   int64  `json:"certificate_id"`
		Tags            string `json:"tags"`
		Notes           string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if inp.Domains == "" || inp.ForwardDomain == "" {
		writeJSONError(w, http.StatusBadRequest, "domains and forward_domain are required")
		return
	}
	if inp.ForwardScheme == "" {
		inp.ForwardScheme = "auto"
	}
	if inp.ForwardHTTPCode == 0 {
		inp.ForwardHTTPCode = 301
	}
	rh := &models.RedirectionHost{
		Domains: inp.Domains, ForwardScheme: inp.ForwardScheme,
		ForwardDomain: inp.ForwardDomain, ForwardHTTPCode: inp.ForwardHTTPCode,
		PreservePath: inp.PreservePath, SSLEnabled: inp.SSLEnabled, SSLForced: inp.SSLForced,
		Enabled: inp.Enabled, CertificateID: inp.CertificateID,
		Tags: inp.Tags, Notes: inp.Notes,
	}
	serverID := s.currentServerID(r)
	ownerID := int64(0)
	if !cu.IsAdmin {
		ownerID = cu.ID
	}
	if msg := s.validateRedirectionForUser(cu, rh); msg != "" { // v2.57.1
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	if conflict, err := models.DomainsConflict(s.DB, serverID, rh.DomainList(), 0, 0); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not validate domains: "+err.Error())
		return
	} else if conflict != "" {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("domain %q is already in use by another proxy or redirect on this server", conflict))
		return
	}
	if msg := s.tenantDomainClaimProblem(cu, serverID, claimRedirect, 0, rh.DomainList()); msg != "" {
		writeJSONError(w, http.StatusConflict, msg)
		return
	}
	resync, msg := s.apiRedirectPreview(r, cu, serverID, rh) // T-1103
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	defer resync.unlessSynced()
	newID, err := models.CreateRedirectionHost(s.DB, serverID, ownerID, rh)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = models.LogActivity(s.DB, serverID, cu.Email, "redirect_create", fmt.Sprintf("redir:%d", newID), rh.Domains, true)
	resync.synced()
	if !s.syncSavedAPI(w, serverID, false, false, newID) {
		return
	}
	created, _ := models.GetRedirectionHost(s.DB, newID)
	if created == nil {
		created = rh
		created.ID = newID
	}
	writeJSON(w, http.StatusCreated, redirectionHostToAPIMap(created))
}

// PUT /api/v1/redirection-hosts/{id}
func (s *Server) apiV1UpdateRedirectionHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetRedirectionHost(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	var inp struct {
		Domains         string `json:"domains"`
		ForwardScheme   string `json:"forward_scheme"`
		ForwardDomain   string `json:"forward_domain"`
		ForwardHTTPCode int    `json:"forward_http_code"`
		PreservePath    bool   `json:"preserve_path"`
		SSLEnabled      bool   `json:"ssl_enabled"`
		SSLForced       bool   `json:"ssl_forced"`
		Enabled         bool   `json:"enabled"`
		Tags            string `json:"tags"`
		Notes           string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	stored := *existing // issue #183: the row before this update
	if inp.Domains != "" {
		existing.Domains = inp.Domains
	}
	if inp.ForwardScheme != "" {
		existing.ForwardScheme = inp.ForwardScheme
	}
	if inp.ForwardDomain != "" {
		existing.ForwardDomain = inp.ForwardDomain
	}
	if inp.ForwardHTTPCode != 0 {
		existing.ForwardHTTPCode = inp.ForwardHTTPCode
	}
	existing.PreservePath = inp.PreservePath
	existing.SSLEnabled = inp.SSLEnabled
	existing.SSLForced = inp.SSLForced
	existing.Enabled = inp.Enabled
	if inp.Tags != "" {
		existing.Tags = inp.Tags
	}
	if inp.Notes != "" {
		existing.Notes = inp.Notes
	}
	if msg := s.validateRedirectionForUser(s.currentUser(r), existing); msg != "" { // v2.57.1
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	rhServer, err := s.claimServerID(claimRedirect, existing.ID, s.currentServerID(r))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not validate domains: "+err.Error())
		return
	}
	if conflict, err := models.DomainsConflict(s.DB, rhServer, existing.DomainList(), 0, existing.ID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not validate domains: "+err.Error())
		return
	} else if conflict != "" {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("domain %q is already in use by another proxy or redirect on this server", conflict))
		return
	}
	if msg := s.tenantDomainClaimProblem(s.currentUser(r), rhServer, claimRedirect, existing.ID, existing.DomainList()); msg != "" {
		writeJSONError(w, http.StatusConflict, msg)
		return
	}
	// Issue #183: see apiV1UpdateProxyHost.
	var skipDropped bool
	existing.CrowdSecSkip, skipDropped = crowdSecSkipOnSave(s.currentUser(r), nil, stored.CrowdSecSkip, redirectCrowdSecScopeChanged(&stored, existing))
	resync, msg := s.apiRedirectPreview(r, s.currentUser(r), s.currentServerID(r), existing) // T-1103
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	defer resync.unlessSynced()
	// Issue #183: cleared before the route changes (clearCrowdSecSkipFirst).
	if err := clearCrowdSecSkipFirst(s.DB, models.SetRedirectionHostCrowdSecSkip, existing.ID, stored.CrowdSecSkip, existing.CrowdSecSkip); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := models.UpdateRedirectionHost(s.DB, existing); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = models.LogActivity(s.DB, s.currentServerID(r), s.currentUserEmail(r), "redirect_update", fmt.Sprintf("redir:%d", id), existing.Domains, true)
	resync.synced()
	if !s.syncSavedAPI(w, s.currentServerID(r), false, false) {
		return
	}
	updated, _ := models.GetRedirectionHost(s.DB, id)
	if updated == nil {
		updated = existing
	}
	out := redirectionHostToAPIMap(updated)
	if skipDropped {
		out["crowdsec_exclusion_removed"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /api/v1/redirection-hosts/{id}
func (s *Server) apiV1DeleteRedirectionHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetRedirectionHost(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	note := s.noteFleetDeletion(models.FleetResourceRedirect, id, existing.Domains)
	if err := models.DeleteRedirectionHost(s.DB, id); err != nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	_ = models.LogActivity(s.DB, s.currentServerID(r), s.currentUserEmail(r), "redirect_delete", fmt.Sprintf("redir:%d", id), "", true)
	s.propagateNotedDeletion(s.currentUserEmail(r), note)
	if !s.syncSavedAPI(w, s.currentServerID(r), false, true) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// POST /api/v1/redirection-hosts/{id}/toggle
func (s *Server) apiV1ToggleRedirectionHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetRedirectionHost(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	resync := &previewResync{done: true}
	if !existing.Enabled {
		if msg := s.tenantDomainClaimProblem(s.currentUser(r), 0, claimRedirect, existing.ID, existing.DomainList()); msg != "" {
			writeJSONError(w, http.StatusConflict, msg)
			return
		}
		// T-1103: switching a non-admin's redirect on is tried on Caddy first.
		on := *existing
		on.Enabled = true
		var msg string
		if resync, msg = s.apiRedirectPreview(r, s.currentUser(r), s.currentServerID(r), &on); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
	}
	defer resync.unlessSynced()
	enabled, err := models.ToggleRedirectionHost(s.DB, id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "not found or error: "+err.Error())
		return
	}
	rh, _ := models.GetRedirectionHost(s.DB, id)
	resync.synced()
	if rh != nil {
		if !s.syncSavedAPI(w, s.currentServerID(r), false, false) {
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": enabled})
}

// --- REST JSON API v1: Raw Routes ---

func rawRouteToAPIMap(r *models.RawRoute) map[string]any {
	return map[string]any{
		"id":                    r.ID,
		"label":                 r.Label,
		"listen":                r.ListenDisplay(), // v2.36.1 (issue #64)
		"json_data":             r.JSONData,
		"caddyfile_src":         r.CaddyfileSrc,
		"enabled":               r.Enabled,
		"certificate_id":        r.CertificateID,
		"force_ssl":             r.ForceSSL,
		"block_common_exploits": r.BlockCommonExploits,
		"owner_email":           r.OwnerEmail,
		"created_at":            r.CreatedAt,
		"updated_at":            r.UpdatedAt,
		// Issue #183: read-only here; set in the form.
		"crowdsec_skip":  r.CrowdSecSkip,
		"appsec_enabled": r.AppSecEnabled,
	}
}

// GET /api/v1/raw-routes
func (s *Server) apiV1ListRawRoutes(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	routes, err := models.ListRawRoutes(s.DB, s.currentServerID(r), cu.ID, cu.IsAdmin, nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(routes))
	for i := range routes {
		out = append(out, rawRouteToAPIMap(&routes[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/raw-routes/{id}
func (s *Server) apiV1GetRawRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	rr, err := models.GetRawRoute(s.DB, id)
	if err != nil || rr == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), rr.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, rawRouteToAPIMap(rr))
}

// GET /api/v1/raw-routes/{id}/held-json — administrators only (issue #184
// round 13). The routes the upgrade migration took off a non-admin's
// Advanced route it held: they may hold whatever an `import` read up to
// v2.68.16, so they are never shown to the owner. An administrator can
// review them and restore them with PUT /api/v1/raw-routes/{id}.
func (s *Server) apiV1HeldRawRouteJSON(w http.ResponseWriter, r *http.Request) {
	if !isAdminUser(s.currentUser(r)) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	held, err := models.GetRawRouteHeldJSON(s.DB, id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "held_json": held})
}

// POST /api/v1/raw-routes
func (s *Server) apiV1CreateRawRoute(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var inp struct {
		Label               string `json:"label"`
		JSONData            string `json:"json_data"`
		CaddyfileSrc        string `json:"caddyfile_src"`
		Enabled             bool   `json:"enabled"`
		CertificateID       int64  `json:"certificate_id"`
		ForceSSL            bool   `json:"force_ssl"`
		BlockCommonExploits bool   `json:"block_common_exploits"`
		Listen              string `json:"listen"` // v2.36.1 (issue #64): e.g. ":7070" or ":7070, :7071"
	}
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if inp.JSONData == "" && strings.TrimSpace(inp.CaddyfileSrc) == "" {
		writeJSONError(w, http.StatusBadRequest, "json_data or caddyfile_src is required")
		return
	}
	rr := &models.RawRoute{
		Label: inp.Label, JSONData: inp.JSONData, CaddyfileSrc: inp.CaddyfileSrc,
		Enabled: inp.Enabled, CertificateID: inp.CertificateID,
		ForceSSL: inp.ForceSSL, BlockCommonExploits: inp.BlockCommonExploits,
		Listen: models.NormalizeRawRouteListen(models.ParseRawRouteListenInput(inp.Listen)), // v2.36.1 (issue #64)
	}
	// Issue #184 review: as in the form, caddyfile_src is authoritative —
	// json_data is derived from it through Caddy, so the stored pair always
	// agree and the tenant checks below see the routes the text produces.
	if msg := s.deriveRawRouteJSON(r, rr); msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	serverID := s.currentServerID(r)
	ownerID := int64(0)
	if !cu.IsAdmin {
		ownerID = cu.ID
	}
	if msg := s.validateRawRouteForUser(cu, rr); msg != "" { // v2.57.1
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	if msg := s.tenantRawRouteClaimProblem(cu, serverID, rr); msg != "" { // see tenant_host_claims.go
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	// T-1079: as the form does, a non-admin's route is tried on Caddy before
	// it is stored, so a route Caddy refuses is refused here, not saved to
	// fail (or be left out of) every later sync of the server.
	resync, msg := s.apiRawRoutePreview(r, cu, serverID, rr)
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	defer resync.unlessSynced()
	newID, err := models.CreateRawRoute(s.DB, serverID, ownerID, rr)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = models.LogActivity(s.DB, serverID, cu.Email, "rawroute_create", fmt.Sprintf("rr:%d", newID), inp.Label, true)
	resync.synced()
	if !s.syncSavedAPI(w, serverID, false, false, newID) {
		return
	}
	created, _ := models.GetRawRoute(s.DB, newID)
	if created == nil {
		created = rr
		created.ID = newID
	}
	writeJSON(w, http.StatusCreated, rawRouteToAPIMap(created))
}

// PUT /api/v1/raw-routes/{id}
func (s *Server) apiV1UpdateRawRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetRawRoute(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	var inp struct {
		Label               string `json:"label"`
		JSONData            string `json:"json_data"`
		CaddyfileSrc        string `json:"caddyfile_src"`
		Enabled             bool   `json:"enabled"`
		CertificateID       int64  `json:"certificate_id"`
		ForceSSL            bool   `json:"force_ssl"`
		BlockCommonExploits bool   `json:"block_common_exploits"`
	}
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	storedJSON := existing.JSONData
	stored := *existing // issue #183: the row before this update
	if inp.Label != "" {
		existing.Label = inp.Label
	}
	// Issue #184 review: new Caddyfile text re-derives json_data (a text-only
	// change can no longer leave the two disagreeing); new json_data without
	// text drops the old text, which no longer describes the route.
	switch {
	case inp.CaddyfileSrc != "":
		existing.CaddyfileSrc = inp.CaddyfileSrc
		if msg := s.deriveRawRouteJSON(r, existing); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
	case inp.JSONData != "":
		existing.JSONData = inp.JSONData
		existing.CaddyfileSrc = ""
	}
	existing.Enabled = inp.Enabled
	existing.ForceSSL = inp.ForceSSL
	existing.BlockCommonExploits = inp.BlockCommonExploits
	if inp.CertificateID != 0 {
		existing.CertificateID = inp.CertificateID
	}
	if msg := s.validateRawRouteForUser(s.currentUser(r), existing); msg != "" { // v2.57.1
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	if msg := s.tenantRawRouteClaimProblem(s.currentUser(r), s.currentServerID(r), existing); msg != "" { // see tenant_host_claims.go
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	// Issue #183: see apiV1UpdateProxyHost.
	var skipDropped bool
	existing.CrowdSecSkip, skipDropped = crowdSecSkipOnSave(s.currentUser(r), nil, stored.CrowdSecSkip, rawCrowdSecScopeChanged(&stored, existing))
	resync, msg := s.apiRawRoutePreview(r, s.currentUser(r), s.currentServerID(r), existing) // T-1079
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	defer resync.unlessSynced()
	// Issue #183: cleared before the route changes (clearCrowdSecSkipFirst).
	if err := clearCrowdSecSkipFirst(s.DB, models.SetRawRouteCrowdSecSkip, existing.ID, stored.CrowdSecSkip, existing.CrowdSecSkip); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := models.UpdateRawRoute(s.DB, existing); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Issue #184 round 12: text adapted by this save, or JSON other than
	// what was stored, leaves the upgrade migration nothing to do.
	if inp.CaddyfileSrc != "" || (inp.JSONData != "" && !jsonEqual(inp.JSONData, storedJSON)) {
		s.rawRouteMigrationSaved(id)
	}
	_ = models.LogActivity(s.DB, s.currentServerID(r), s.currentUserEmail(r), "rawroute_update", fmt.Sprintf("rr:%d", id), existing.Label, true)
	resync.synced()
	if !s.syncSavedAPI(w, s.currentServerID(r), false, false) {
		return
	}
	updated, _ := models.GetRawRoute(s.DB, id)
	if updated == nil {
		updated = existing
	}
	out := rawRouteToAPIMap(updated)
	if skipDropped {
		out["crowdsec_exclusion_removed"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /api/v1/raw-routes/{id}
func (s *Server) apiV1DeleteRawRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetRawRoute(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	note := s.noteFleetDeletion(models.FleetResourceRawRoute, id, existing.Label)
	if err := models.DeleteRawRoute(s.DB, id); err != nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	s.forgetRawLocalAddr(id) // T-1081
	_ = models.LogActivity(s.DB, s.currentServerID(r), s.currentUserEmail(r), "rawroute_delete", fmt.Sprintf("rr:%d", id), "", true)
	s.propagateNotedDeletion(s.currentUserEmail(r), note)
	if !s.syncSavedAPI(w, s.currentServerID(r), false, true) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// POST /api/v1/raw-routes/{id}/toggle
func (s *Server) apiV1ToggleRawRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetRawRoute(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	resync := &previewResync{done: true}
	if !existing.Enabled {
		// T-1115: switching a non-admin's Advanced route on is tried on
		// Caddy first, as the proxy and redirect toggles are (T-1103), so
		// a route Caddy refuses answers 400 and stays off instead of 200
		// and then being left out by the changed-rows check (T-1079).
		// Switching off only removes routes and is not previewed.
		on := *existing
		on.Enabled = true
		var msg string
		if resync, msg = s.apiRawRoutePreview(r, s.currentUser(r), s.currentServerID(r), &on); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
	}
	defer resync.unlessSynced()
	enabled, err := models.ToggleRawRoute(s.DB, id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "not found or error: "+err.Error())
		return
	}
	rr, _ := models.GetRawRoute(s.DB, id)
	resync.synced()
	if rr != nil {
		if !s.syncSavedAPI(w, s.currentServerID(r), false, false) {
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": enabled})
}

// --- REST JSON API v1: Certificates ---

// apiCallerMaySeeSecrets reports whether this request may be shown stored
// secrets such as certificate private keys: a signed-in browser session or a
// full-scope token. read_only and proxy_write tokens are the kind of credential
// that ends up in dashboards and CI logs, so they never receive key material
// even when the user that owns them could read it.
func apiCallerMaySeeSecrets(r *http.Request) bool {
	switch currentAPITokenScope(r) {
	case "", models.TokenScopeFull:
		return true
	}
	return false
}

func certificateToAPIMap(c *models.Certificate, includeSecrets bool) map[string]any {
	ownerID := int64(0)
	if c.OwnerID.Valid {
		ownerID = c.OwnerID.Int64
	}
	out := map[string]any{
		"id":             c.ID,
		"name":           c.Name,
		"domains":        c.Domains,
		"source":         c.Source,
		"cert_pem":       c.CertPEM,
		"key_pem":        c.KeyPEM,
		"cert_path":      c.CertPath,
		"key_path":       c.KeyPath,
		"dns_provider":   c.DNSProvider,
		"dns_profile_id": c.DNSProfileID,
		"owner_id":       ownerID,
		"owner_email":    c.OwnerEmail,
		"created_at":     c.CreatedAt,
		"updated_at":     c.UpdatedAt,
	}
	// Security (v2.57.1): private keys and file paths are only for callers who
	// may manage the row. The list endpoint used to return key_pem for every
	// admin-owned (global) certificate to any role — including read-only
	// tokens — because the single-row GET checked ownership and the list did not.
	if !includeSecrets {
		delete(out, "key_pem")
		delete(out, "key_path")
		delete(out, "cert_path")
	}
	return out
}

// GET /api/v1/certificates
func (s *Server) apiV1ListCertificates(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	certs, err := models.ListCertificatesForUser(s.DB, s.currentServerID(r), cu.ID, cu.IsAdmin, nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(certs))
	for i := range certs {
		out = append(out, certificateToAPIMap(&certs[i], s.canManageOwned(cu, certs[i].OwnerID) && apiCallerMaySeeSecrets(r)))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/certificates/{id}
func (s *Server) apiV1GetCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	c, err := models.GetCertificate(s.DB, id)
	if err != nil || c == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), c.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, certificateToAPIMap(c, apiCallerMaySeeSecrets(r))) // canManageOwned passed above
}

// POST /api/v1/certificates
func (s *Server) apiV1CreateCertificate(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if cu == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var inp struct {
		Name         string `json:"name"`
		Domains      string `json:"domains"`
		Source       string `json:"source"`
		CertPEM      string `json:"cert_pem"`
		KeyPEM       string `json:"key_pem"`
		CertPath     string `json:"cert_path"`
		KeyPath      string `json:"key_path"`
		DNSProvider  string `json:"dns_provider"`
		DNSProfileID string `json:"dns_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if inp.Name == "" {
		writeJSONError(w, http.StatusBadRequest, "name is required")
		return
	}
	if inp.Source == "" {
		inp.Source = "pem"
	}
	c := &models.Certificate{
		Name: inp.Name, Domains: inp.Domains, Source: inp.Source,
		CertPEM: inp.CertPEM, KeyPEM: inp.KeyPEM,
		CertPath: inp.CertPath, KeyPath: inp.KeyPath,
		DNSProvider: inp.DNSProvider, DNSProfileID: inp.DNSProfileID,
	}
	serverID := s.currentServerID(r)
	ownerID := int64(0)
	if !cu.IsAdmin {
		ownerID = cu.ID
	}
	newID, err := models.CreateCertificate(s.DB, serverID, ownerID, c)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = models.LogActivity(s.DB, serverID, cu.Email, "cert_create", fmt.Sprintf("cert:%d", newID), inp.Name, true)
	created, _ := models.GetCertificate(s.DB, newID)
	if created == nil {
		created = c
		created.ID = newID
	}
	writeJSON(w, http.StatusCreated, certificateToAPIMap(created, apiCallerMaySeeSecrets(r)))
}

// PUT /api/v1/certificates/{id}
func (s *Server) apiV1UpdateCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetCertificate(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	var inp struct {
		Name         string `json:"name"`
		Domains      string `json:"domains"`
		Source       string `json:"source"`
		CertPEM      string `json:"cert_pem"`
		KeyPEM       string `json:"key_pem"`
		CertPath     string `json:"cert_path"`
		KeyPath      string `json:"key_path"`
		DNSProvider  string `json:"dns_provider"`
		DNSProfileID string `json:"dns_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&inp); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if inp.Name != "" {
		existing.Name = inp.Name
	}
	if inp.Domains != "" {
		existing.Domains = inp.Domains
	}
	if inp.Source != "" {
		existing.Source = inp.Source
	}
	if inp.CertPEM != "" {
		existing.CertPEM = inp.CertPEM
	}
	if inp.KeyPEM != "" {
		existing.KeyPEM = inp.KeyPEM
	}
	if inp.CertPath != "" {
		existing.CertPath = inp.CertPath
	}
	if inp.KeyPath != "" {
		existing.KeyPath = inp.KeyPath
	}
	if inp.DNSProvider != "" {
		existing.DNSProvider = inp.DNSProvider
	}
	if inp.DNSProfileID != "" {
		existing.DNSProfileID = inp.DNSProfileID
	}
	if err := models.UpdateCertificate(s.DB, existing); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = models.LogActivity(s.DB, s.currentServerID(r), s.currentUserEmail(r), "cert_update", fmt.Sprintf("cert:%d", id), existing.Name, true)
	updated, _ := models.GetCertificate(s.DB, id)
	if updated == nil {
		updated = existing
	}
	writeJSON(w, http.StatusOK, certificateToAPIMap(updated, apiCallerMaySeeSecrets(r)))
}

// DELETE /api/v1/certificates/{id}
func (s *Server) apiV1DeleteCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := models.GetCertificate(s.DB, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.canManageOwned(s.currentUser(r), existing.OwnerID) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	if inUse, _ := models.CertificateInUse(s.DB, id); inUse > 0 {
		writeJSONError(w, http.StatusConflict, "certificate is in use by one or more hosts; remove references first")
		return
	}
	if err := models.DeleteCertificate(s.DB, id); err != nil {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	_ = models.LogActivity(s.DB, s.currentServerID(r), s.currentUserEmail(r), "cert_delete", fmt.Sprintf("cert:%d", id), "", true)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// apiRawRoutePreview (T-1079) is the Caddy preview the raw-route form runs
// before a save (previewRawRouteValidate), for the REST API's create and
// update of a non-admin's route. An administrator's API save is not
// previewed, as before: Caddy refusing it fails the sync, which is the
// administrator's to fix. msg is the refusal as the caller may see it.
// Otherwise the returned resync must be deferred (unlessSynced) and marked
// synced before the save's own sync: an accepted preview is already live
// (T-0965).
func (s *Server) apiRawRoutePreview(r *http.Request, cu *models.User, serverID int64, rr *models.RawRoute) (*previewResync, string) {
	if isAdminUser(cu) {
		return &previewResync{done: true}, ""
	}
	if !rr.OwnerID.Valid && cu != nil {
		// A new row is built as the sync builds it: as this account's.
		rr.OwnerID = sql.NullInt64{Int64: cu.ID, Valid: true}
	}
	if msg := s.messageFor(r, s.previewRawRouteValidate(serverID, rr)); msg != "" {
		return nil, msg
	}
	return s.resyncAfterPreview(serverID), ""
}

// apiProxyHostPreview (T-1103) is apiRawRoutePreview for a proxy host: the
// form's Caddy preview (previewProxyHostValidate), run for a non-admin's
// REST save or enable. An administrator's API call is not previewed.
func (s *Server) apiProxyHostPreview(r *http.Request, cu *models.User, serverID int64, ph *models.ProxyHost) (*previewResync, string) {
	return s.apiProxyHostPreviewProfile(r, cu, serverID, ph, -1)
}

// apiProxyHostPreviewProfile is apiProxyHostPreview with the host built with
// middleware profile profileID (0 for none; < 0 keeps the stored one), as
// the save will attach it (T-1181).
func (s *Server) apiProxyHostPreviewProfile(r *http.Request, cu *models.User, serverID int64, ph *models.ProxyHost, profileID int64) (*previewResync, string) {
	if isAdminUser(cu) {
		return &previewResync{done: true}, ""
	}
	row := *ph
	if !row.OwnerID.Valid && row.ID == 0 && cu != nil {
		// A new row is built as the sync builds it: as this account's.
		row.OwnerID = sql.NullInt64{Int64: cu.ID, Valid: true}
	}
	if msg := s.messageFor(r, s.previewProxyHostValidateProfile(serverID, &row, profileID)); msg != "" {
		return nil, msg
	}
	return s.resyncAfterPreview(serverID), ""
}

// apiRedirectPreview (T-1103) is apiProxyHostPreview for a redirection.
func (s *Server) apiRedirectPreview(r *http.Request, cu *models.User, serverID int64, rh *models.RedirectionHost) (*previewResync, string) {
	if isAdminUser(cu) {
		return &previewResync{done: true}, ""
	}
	row := *rh
	if !row.OwnerID.Valid && row.ID == 0 && cu != nil {
		row.OwnerID = sql.NullInt64{Int64: cu.ID, Valid: true}
	}
	if msg := s.messageFor(r, s.previewRedirectValidate(serverID, &row)); msg != "" {
		return nil, msg
	}
	return s.resyncAfterPreview(serverID), ""
}

// deriveRawRouteJSON replaces rr.JSONData and rr.Listen with what Caddy
// adapts rr.CaddyfileSrc to. A route without Caddyfile text is left alone.
// The derived listen set is authoritative: text on the standard ports
// clears a custom listen set, so the route never serves on a port its text
// does not name. Returns an error message for the client, or "".
func (s *Server) deriveRawRouteJSON(r *http.Request, rr *models.RawRoute) string {
	src := strings.TrimSpace(rr.CaddyfileSrc)
	if src == "" {
		return ""
	}
	tenant := !isAdminUser(s.currentUser(r))
	if why := s.tenantRawRouteTextProblem(src); why != "" && tenant {
		return why
	}
	jsonData, listen, result, err := s.adaptRawRouteCaddyfileResult(s.caddyForRequest(r), src)
	if err != nil {
		return "Caddyfile rejected by Caddy: " + err.Error()
	}
	if tenant {
		if why := s.tenantRawRouteAdaptedProblem(jsonData, listen, result); why != "" {
			return why
		}
	}
	rr.CaddyfileSrc = src
	rr.JSONData = jsonData
	rr.Listen = listen
	return ""
}

// removeString returns list without v.
func removeString(list []string, v string) []string {
	var out []string
	for _, x := range list {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
