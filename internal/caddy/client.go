// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Client talks to a single Caddy instance's admin API.
//
// The AdminURL can be:
//   - http://host:port  — plain TCP (default Caddy: http://localhost:2019)
//   - https://host:port — if you've wrapped the admin API behind a TLS proxy
//   - unix:///path/to/caddy-admin.sock — dials a Unix domain socket instead
//     of TCP. The path is taken verbatim after "unix://". All HTTP requests
//     then use a dummy "http://unix/..." scheme; the transport rewrites the
//     dial target to the socket file.
//
// If Username/Password are set, every request includes an
// `Authorization: Basic <base64(user:pass)>` header so the call can traverse
// a reverse proxy that enforces HTTP Basic Auth in front of port 2019.
type Client struct {
	AdminURL string
	Username string
	Password string
	// socketPath is populated when AdminURL has the unix:// scheme; the
	// effective URL sent to the HTTP transport is rewritten to http://unix.
	socketPath string
	HTTP       *http.Client
	// AdaptTextCheck, when set, is run on every Caddyfile sent to Adapt. A
	// non-empty return refuses the request before Caddy sees it. CaddyUI sets
	// it on the client used for a non-admin's request, because Caddy
	// substitutes {$ENV} while adapting and its errors echo parsed text — so the
	// text has to be refused BEFORE adapting, not inspected afterwards.
	AdaptTextCheck func(caddyfile string) string
	// MaxAdaptBytes, when not 0, is the largest adapted config Adapt
	// accepts from Caddy (issue #184 round 13): CaddyUI sets it for a
	// non-admin's request, and a larger answer is refused as the text's
	// own fault (IsCaddyfileRejected), not read in full.
	MaxAdaptBytes int64
	// SanitizeAdaptErrors, when set, keeps Caddy's internals out of the
	// errors Adapt returns (SanitizeCaddyError): it is set on the clients
	// that adapt text on a non-admin's behalf (T-0935).
	SanitizeAdaptErrors bool
}

// New returns a Client configured to talk to adminURL. Pass empty strings for
// username/password to skip the Authorization header.
func New(adminURL, username, password string) *Client {
	adminURL = strings.TrimRight(adminURL, "/")
	c := &Client{
		AdminURL: adminURL,
		Username: username,
		Password: password,
	}
	// Detect unix:// scheme and wire a custom transport that dials the socket.
	// The caller-facing AdminURL is replaced with http://unix so net/http will
	// build a valid request; the transport's DialContext ignores the host.
	if strings.HasPrefix(adminURL, "unix://") {
		c.socketPath = strings.TrimPrefix(adminURL, "unix://")
		c.AdminURL = "http://unix"
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", c.socketPath)
			},
		}
		c.HTTP = &http.Client{Timeout: 10 * time.Second, Transport: tr}
		return c
	}
	c.HTTP = &http.Client{Timeout: 10 * time.Second}
	return c
}

// EndpointKey names the admin endpoint c talks to, for per-endpoint state
// such as the guarded transport probe cache: unix://<socket path> for a unix
// socket, else the AdminURL without a trailing slash. AdminURL alone cannot
// be used: every unix socket client has AdminURL http://unix, so state of
// one Caddy would be taken for another's (T-1042).
func (c *Client) EndpointKey() string {
	if c == nil {
		return ""
	}
	if c.socketPath != "" {
		return "unix://" + c.socketPath
	}
	return strings.TrimRight(c.AdminURL, "/")
}

// EndpointKey is (*Client).EndpointKey for a stored admin URL, without
// building a client: New(adminURL, "", "").EndpointKey() == EndpointKey(adminURL).
func EndpointKey(adminURL string) string {
	adminURL = strings.TrimRight(adminURL, "/")
	if strings.HasPrefix(adminURL, "unix://") {
		return "unix://" + strings.TrimPrefix(adminURL, "unix://")
	}
	return adminURL
}

// applyAuth attaches HTTP Basic Auth to req when credentials are configured.
func (c *Client) applyAuth(req *http.Request) {
	if c.Username != "" || c.Password != "" {
		req.SetBasicAuth(c.Username, c.Password)
	}
}

// Ping does a cheap GET /config/ against the admin API and returns (status, err).
// Used by the health poller so it goes through the same transport + auth as
// the rest of the client (works for unix sockets and basic-auth-wrapped endpoints).
func (c *Client) Ping(ctx context.Context) (int, error) {
	code, _, err := c.PingConfig(ctx)
	return code, err
}

// PingConfig reuses the health check's bounded response for route detection.
// The status still determines health even if the body cannot be compared.
func (c *Client) PingConfig(ctx context.Context) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.AdminURL+"/config/", nil)
	if err != nil {
		return 0, nil, err
	}
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit || resp.StatusCode != http.StatusOK {
		body = nil
	}
	return resp.StatusCode, body, nil
}

// AdminBindProbe reports how the admin endpoint is bound (T-1004 review
// round 3). Caddy checks the Host header of admin requests only when its
// admin endpoint listens on one interface; bound to a wildcard address
// (0.0.0.0, [::], ":2019" — the shipped compose's CADDY_ADMIN) it checks
// none, so every address of the Caddy host answers. hostCheckOff is true
// when a GET of /config/admin with a Host header that names no allowed
// origin is answered; listen is the admin listen address from the config,
// when it sets one. known is false when it cannot tell: an admin endpoint on
// a unix socket (not reachable over the network), one behind a proxy that
// authenticates (the proxy, not Caddy, sees the Host header), or no answer.
func (c *Client) AdminBindProbe(ctx context.Context) (hostCheckOff bool, listen string, known bool) {
	if c.socketPath != "" || c.Username != "" || c.Password != "" {
		return false, "", false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.AdminURL+"/config/admin", nil)
	if err != nil {
		return false, "", false
	}
	req.Host = "caddyui-bind-probe.invalid"
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false, "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusForbidden && strings.Contains(string(body), "host not allowed"):
		// Caddy's own Host check refused it. (A 403 for anything else —
		// enforce_origin's missing Origin, a proxy in front — says
		// nothing about the Host check.)
		return false, "", true
	case resp.StatusCode/100 != 2:
		return false, "", false
	}
	var admin struct {
		Listen string `json:"listen"`
	}
	_ = json.Unmarshal(body, &admin)
	return true, admin.Listen, true
}

type LoadedConfig struct {
	Apps map[string]any `json:"apps"`
}

func (c *Client) Load(cfg map[string]any) error {
	return c.send(http.MethodPost, "/load", cfg)
}

// UpstreamStatus is one entry from Caddy's /reverse_proxy/upstreams response.
type UpstreamStatus struct {
	Address     string `json:"address"`
	NumRequests int    `json:"num_requests"`
	Fails       int    `json:"fails"`
	// v2.9.216: needs `json:"healthy"` so the field is serialised lowercase
	// to match the proxy_hosts.html JS that reads `u.healthy`. Without the
	// tag Go marshalled this as "Healthy" (capital H) and the JS read
	// undefined → falsy → painted every Live-upstream pill red regardless
	// of Caddy's real verdict.
	Healthy bool `json:"healthy"`
}

// CaddyVersion holds the version information returned by Caddy's root endpoint.
type CaddyVersion struct {
	Version string `json:"version"`
}

// GetVersionFromAdmin fetches Caddy's version from this client's admin API
// root endpoint without consulting process-local environment variables. Fleet
// callers need this strict form so a failed remote lookup cannot accidentally
// report the CaddyUI host's CADDY_VERSION for a different node.
func (c *Client) GetVersionFromAdmin(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.AdminURL+"/", nil)
	if err == nil {
		c.applyAuth(req)
		resp, err := c.HTTP.Do(req)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var v CaddyVersion
				if err := json.NewDecoder(resp.Body).Decode(&v); err == nil && v.Version != "" {
					return v.Version, nil
				}
			}
		}
	}
	return "", fmt.Errorf("caddy version unavailable")
}

// GetVersion fetches Caddy's version from the admin API root endpoint.
// Falls back to the CADDY_VERSION environment variable when the admin API
// does not expose a version endpoint (custom builds, older instances).
func (c *Client) GetVersion(ctx context.Context) (string, error) {
	if version, err := c.GetVersionFromAdmin(ctx); err == nil {
		return version, nil
	}
	// Admin API root unavailable — fall back to CADDY_VERSION env var.
	if ev := os.Getenv("CADDY_VERSION"); ev != "" {
		return ev, nil
	}
	return "", fmt.Errorf("caddy version unavailable")
}

// GetUpstreamHealth fetches the live upstream health from Caddy's admin API.
// Returns nil without error when the endpoint isn't available (older Caddy).
func (c *Client) GetUpstreamHealth(ctx context.Context) ([]UpstreamStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.AdminURL+"/reverse_proxy/upstreams", nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil // endpoint not available
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("caddy upstreams: status %d", resp.StatusCode)
	}
	var result []UpstreamStatus
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	for i := range result {
		result[i].Healthy = result[i].Fails == 0
	}
	return result, nil
}

// LoadConfig POSTs a full config to /load. A config Caddy accepts is APPLIED
// to the live server; a rejected config changes nothing and the error carries
// Caddy's diagnostic.
//
// This was named Validate and posted /load?validate_only=true until T-0965.
// Caddy does not implement validate_only (it is ignored, confirmed on Caddy
// 2.11.7), so every "validation" was really an apply. The name now says what
// it does. Use it only for the config you mean to run. To test a config
// without keeping it, use ProbeLoad; to ask whether a module exists, use
// /adapt (see HasWAFModule and HasCrowdSecModule).
func (c *Client) LoadConfig(cfg map[string]any) error {
	return c.send(http.MethodPost, "/load", cfg)
}

// IsLoadRefusal distinguishes provisioning failures from malformed
// preconditions and unrelated admin API errors. Only refusals can safely
// trigger isolation of individual tenant routes.
func IsLoadRefusal(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "caddy POST /load status 400:") {
		return true
	}
	body, ok := strings.CutPrefix(msg, "caddy POST /config/ status 500:")
	if !ok {
		return false
	}
	var response struct {
		Error string `json:"error"`
	}
	return json.Unmarshal([]byte(body), &response) == nil && strings.HasPrefix(response.Error, "loading new config:")
}

// RestoreError reports that ProbeLoad could not put the original config back,
// so the server may still be running the probe config. Probe is Caddy's
// rejection of the probe, or nil when the probe was accepted.
type RestoreError struct {
	Probe   error
	Restore error
}

func (e *RestoreError) Error() string {
	if e.Probe != nil {
		return fmt.Sprintf("%v; restoring the previous config also failed: %v", e.Probe, e.Restore)
	}
	return fmt.Sprintf("probe: restoring the previous config failed: %v", e.Restore)
}

func (e *RestoreError) Unwrap() []error { return []error{e.Probe, e.Restore} }

// ProbeLoad asks the live Caddy to fully provision cfg and then puts the
// config it was running back. It fetches the live config, sends /load with
// cfg, and then ALWAYS sends /load with the original config again, whether
// cfg was accepted or rejected. The returned error is Caddy's rejection of
// cfg; if the restore itself fails that error is returned too, because the
// server may then be left running cfg.
//
// Use it only when a check really needs provisioning (an /adapt cannot tell
// you whether a JSON field is known). While the probe runs the probe config
// is live for a moment. mutate receives a deep copy of the live config read
// here and adds the one change to check, so the probe and the restore come
// from the same read. Callers that share Caddy with a sync must hold the sync
// lock for the whole call, or a sync landing between the read and the
// restore would be rolled back.
func (c *Client) ProbeLoad(mutate func(cfg map[string]any)) error {
	original, _, err := c.FetchConfig()
	if err != nil {
		return fmt.Errorf("probe: fetch live config: %w", err)
	}
	if original == nil {
		original = map[string]any{}
	}
	raw, err := json.Marshal(original)
	if err != nil {
		return fmt.Errorf("probe: copy live config: %w", err)
	}
	cfg := map[string]any{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("probe: copy live config: %w", err)
	}
	if mutate != nil {
		mutate(cfg)
	}
	probeErr := c.send(http.MethodPost, "/load", cfg)
	if restoreErr := c.send(http.MethodPost, "/load", original); restoreErr != nil {
		return &RestoreError{Probe: probeErr, Restore: restoreErr}
	}
	return probeErr
}

// PutPath upserts the config value at the given path (e.g. "/config/apps/http/servers/srv0/routes").
// Uses POST which is Caddy's "set or replace" semantic for OBJECTS (PUT is strict insert and
// 409s if the key exists). NOTE: for arrays, POST appends the body as a single element, which
// would nest an array inside the array. Use PatchPath to replace an array wholesale.
func (c *Client) PutPath(path string, val any) error {
	return c.send(http.MethodPost, path, val)
}

// PatchPath replaces the existing config value at the given path. Required for
// array paths like .../routes where POST would append-and-nest rather than replace.
// Fails with 404 if the path doesn't exist — callers should use PutPath for first writes.
func (c *Client) PatchPath(path string, val any) error {
	return c.send(http.MethodPatch, path, val)
}

// DeletePath removes the config key at the given path from the live Caddy config.
// No-op (returns nil) if the path does not exist (404).
//
// path may be given with or without the leading "/config" (v2.59.3): three
// callers passed the full "/config/apps/..." form, which became
// "/config/config/apps/..." and was answered with HTTP 500 "invalid traversal
// path", so clearing the :80 server, removing a stale own-port server and
// re-enabling HTTP/3 all failed.
func (c *Client) DeletePath(path string) error {
	path = "/" + strings.TrimPrefix(strings.TrimPrefix(path, "/config/"), "/")
	req, err := http.NewRequestWithContext(context.Background(), http.MethodDelete, c.AdminURL+"/config"+path, nil)
	if err != nil {
		return err
	}
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("caddy DELETE %s: status %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// PostAdminJSON calls a non-config Caddy admin endpoint and decodes its JSON
// response. Community modules (for example CrowdSec) expose operational health
// routes alongside Caddy's core /config API, so they need the same transport
// and Basic Auth handling as the rest of this client.
func (c *Client) PostAdminJSON(path string, val any, out any) error {
	body, err := json.Marshal(val)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.AdminURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("caddy POST %s: status %d: %s", path, resp.StatusCode, strings.TrimSpace(string(responseBody)))
	}
	if out == nil || len(responseBody) == 0 {
		return nil
	}
	if err := json.Unmarshal(responseBody, out); err != nil {
		return fmt.Errorf("decode caddy POST %s: %w", path, err)
	}
	return nil
}

// AdaptResult is what /adapt returns: the fully-resolved Caddy JSON config under
// "result", plus any warnings the adapter emitted (unknown directives, deprecations).
type AdaptResult struct {
	Result   map[string]any   `json:"result"`
	Warnings []map[string]any `json:"warnings"`
}

// Adapt sends Caddyfile source to Caddy's /adapt endpoint and returns the JSON config
// Caddy would run if that Caddyfile were loaded. Does NOT modify the live config.
// caddyfileRejected is an Adapt error that is about the text itself — the
// AdaptTextCheck refused it, it nests too deeply, or Caddy's adapter
// answered 400 — rather than about reaching Caddy (issue #184 round 11).
type caddyfileRejected struct{ msg string }

func (e caddyfileRejected) Error() string { return e.msg }

// IsCaddyfileRejected reports whether err, from Adapt, says the text
// itself was refused; any other error may go away when tried again.
func IsCaddyfileRejected(err error) bool {
	var r caddyfileRejected
	return errors.As(err, &r)
}

func (c *Client) Adapt(caddyfile string) (*AdaptResult, error) {
	if c.AdaptTextCheck != nil {
		if msg := c.AdaptTextCheck(caddyfile); msg != "" {
			return nil, caddyfileRejected{msg}
		}
	}
	// Issue #184 round 8: deeply nested text makes Caddy's adapter use
	// memory that grows with tokens × depth; see MaxCaddyfileNestingDepth.
	// Text the lexer cannot read is left for Caddy to reject.
	if depth, ok := CaddyfileNestingDepth(caddyfile); ok && depth > MaxCaddyfileNestingDepth {
		return nil, caddyfileRejected{fmt.Sprintf("the Caddyfile nests blocks %d levels deep; the limit is %d", depth, MaxCaddyfileNestingDepth)}
	}
	req, err := http.NewRequest(http.MethodPost, c.AdminURL+"/adapt", strings.NewReader(caddyfile))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if c.SanitizeAdaptErrors {
			// The error names the admin API's address; keep only how the
			// request failed (the upgrade check tells a connection Caddy
			// dropped mid-request from one it never accepted).
			msg := "caddy adapt: Caddy could not be reached"
			switch e := err.Error(); {
			case strings.Contains(e, "EOF"):
				msg += " (EOF)"
			case strings.Contains(e, "connection reset"):
				msg += " (connection reset)"
			}
			return nil, sanitizedError{msg, err}
		}
		return nil, fmt.Errorf("caddy adapt: %w", err)
	}
	defer resp.Body.Close()
	var body []byte
	if c.MaxAdaptBytes > 0 {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, c.MaxAdaptBytes+1))
		if int64(len(body)) > c.MaxAdaptBytes && resp.StatusCode < 300 {
			return nil, caddyfileRejected{fmt.Sprintf("the configuration Caddy adapted the text to is larger than %d MiB; make the Caddyfile smaller", c.MaxAdaptBytes>>20)}
		}
	} else {
		body, _ = io.ReadAll(resp.Body)
	}
	if resp.StatusCode >= 300 && c.SanitizeAdaptErrors {
		body = []byte(SanitizeCaddyError(string(body)))
	}
	if resp.StatusCode == http.StatusBadRequest {
		return nil, &AdaptStatusError{Status: resp.StatusCode, err: caddyfileRejected{"caddy rejected Caddyfile: " + strings.TrimSpace(string(body))}}
	}
	if resp.StatusCode >= 300 {
		return nil, &AdaptStatusError{Status: resp.StatusCode, err: fmt.Errorf("caddy rejected Caddyfile: %s", strings.TrimSpace(string(body)))}
	}
	var out AdaptResult
	if err := json.Unmarshal(body, &out); err != nil {
		if c.SanitizeAdaptErrors {
			return nil, sanitizedError{"parse adapt response: Caddy's answer could not be read", err}
		}
		return nil, fmt.Errorf("parse adapt response: %w", err)
	}
	return &out, nil
}

// AdaptStatusError is an Adapt error carrying the HTTP status Caddy's admin
// API answered with, so a caller can tell "Caddy answered, with an error"
// from "Caddy could not be reached" (T-1033). Its text is unchanged.
type AdaptStatusError struct {
	Status int
	err    error
}

func (e *AdaptStatusError) Error() string { return e.err.Error() }
func (e *AdaptStatusError) Unwrap() error { return e.err }

// sanitizedError shows msg but keeps the underlying error for errors.Is
// and errors.As, so callers still tell an unreachable Caddy apart.
type sanitizedError struct {
	msg string
	err error
}

func (e sanitizedError) Error() string { return e.msg }
func (e sanitizedError) Unwrap() error { return e.err }

func (c *Client) send(method, path string, val any) error {
	return c.sendConditional(method, path, val, "")
}

var ErrConfigChanged = errors.New("The live configuration changed outside CaddyUI. Review it before trying again.")
var ErrMissingConfigETag = errors.New("Caddy did not return an ETag for /config/")

// ReplaceConfigIfMatch uses /config/ because /load ignores If-Match.
func (c *Client) ReplaceConfigIfMatch(cfg map[string]any, tag string) error {
	if tag == "" {
		return ErrMissingConfigETag
	}
	return c.sendConditional(http.MethodPost, "/config/", cfg, tag)
}

func (c *Client) sendConditional(method, path string, val any, tag string) error {
	body, err := json.Marshal(val)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, c.AdminURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tag != "" {
		req.Header.Set("If-Match", tag)
	}
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("caddy %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if tag != "" && resp.StatusCode == http.StatusPreconditionFailed {
		return ErrConfigChanged
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("caddy %s %s status %d: %s", method, path, resp.StatusCode, string(msg))
	}
	return nil
}

// BuildProxyRoute constructs a single route for a proxy host. If advancedHandlers
// is non-nil, those handlers are inserted before the reverse_proxy handler so
// directives like `header`, `encode`, `request_body` run on the incoming request
// before it's proxied.
// sortedKeys returns a map's keys in a stable order.
//
// v2.30.0: generated config must be byte-identical for identical input.
// Several handlers turn a map into a JSON *array* (a "delete" header list, for
// instance), and Go randomises map iteration, so those arrays came out in a
// different order on every call. Caddy compares configs structurally, so an
// unchanged host looked changed on every sync — an avoidable reload each time
// and a spurious entry in every config snapshot diff.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// basicAuthAccounts maps stored per-host basic-auth users to Caddy's
// http_basic account list. Each account's password is the bcrypt hash string
// as stored (the provider's hash.algorithm is set to "bcrypt"). Entries with an
// empty username or hash are skipped so a half-filled row can't silently create
// an unusable or blank credential.
func basicAuthAccounts(users []models.BasicAuthUser) []any {
	accounts := make([]any, 0, len(users))
	for _, u := range users {
		username := strings.TrimSpace(u.Username)
		hash := strings.TrimSpace(u.BcryptHash)
		if username == "" || hash == "" {
			continue
		}
		accounts = append(accounts, map[string]any{
			"username": username,
			"password": hash,
		})
	}
	return accounts
}

// RateLimitClientKey is the key of the per-host rate limit: the client IP,
// as Caddy's server works it out for every request (the remote address, or
// the forwarded client address when the request comes from a trusted
// proxy) and stores in the request variable client_ip
// (caddyhttp/server.go ClientIPVarKey). {http.vars.client_ip} is its
// placeholder in JSON config; {client_ip} is only the Caddyfile shorthand
// of it (httpcaddyfile/shorthands.go), and there is no
// {http.request.client_ip} (T-1088).
const RateLimitClientKey = "{http.vars.client_ip}"

// MaxRateLimitEvents is the most requests per window a per-host rate limit
// is deployed with, for every account (T-1091). caddy-ratelimit v0.1.0
// reserves a ring of max_events timestamps, 24 bytes each, for every key
// on its first request, and the key is the client IP
// (RateLimitClientKey), so every client address seen within the window
// costs max_events x 24 bytes of Caddy's heap. Measured on Caddy v2.11.9
// with 200 client addresses: 240 KB of heap per address at 10,000, 2.3 MB
// at 100,000, and 23 MB at 1,000,000, the form's limit until v2.69.4 (200
// addresses took 4.7 GB). A host saved with more is deployed with this
// many; a non-admin's host is held to less (the server package's
// tenantRateLimitMaxEvents).
const MaxRateLimitEvents = 100000

func BuildProxyRoute(p models.ProxyHost, advancedHandlers []any) map[string]any {
	domains := models.NormalizeHostnames(p.DomainList())

	// Build upstreams list: primary + any extra (Feature D).
	upstreams := []any{map[string]any{"dial": fmt.Sprintf("%s:%d", p.ForwardHost, p.ForwardPort)}}
	for _, u := range p.ExtraUpstreamList() {
		u = strings.TrimSpace(u)
		if u != "" {
			upstreams = append(upstreams, map[string]any{"dial": u})
		}
	}

	reverseProxy := map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": upstreams,
	}
	// Load balancing: StickySessions overrides all; otherwise respect LBPolicy;
	// default to round_robin for multi-upstream hosts.
	if len(upstreams) > 1 {
		policyMap := map[string]any{"policy": "round_robin"}
		if p.StickySessions {
			cookieName := p.StickyCookieName
			if cookieName == "" {
				cookieName = "lb_backend"
			}
			cookiePolicy := map[string]any{"policy": "cookie", "name": cookieName}
			// T-0980: Caddy's cookie policy has only name, secret, max_age and
			// fallback. Path, HttpOnly, Secure and SameSite made Caddy refuse the
			// config; they have no effect.
			_, _, _, _ = p.LBCookiePath, p.LBCookieHTTPOnly, p.LBCookieSecure, p.LBCookieSameSite
			// v2.9.83: lb_cookie_secret — HMAC secret to sign/verify cookie values.
			if p.LBCookieSecret != "" {
				cookiePolicy["secret"] = p.LBCookieSecret
			}
			// v2.9.133: lb_cookie_max_age_sec — max-age of the sticky cookie in seconds (0 = session).
			if p.LBCookieMaxAgeSec > 0 {
				// T-0980: max_age is a Caddy duration; a bare int meant nanoseconds.
				cookiePolicy["max_age"] = fmt.Sprintf("%ds", p.LBCookieMaxAgeSec)
			}
			policyMap = cookiePolicy
		} else if LBPolicyOK(p.LBPolicy) { // T-1010: an unknown policy is left out
			// T-0980: Caddy's module is random_choose; random_choice made Caddy
			// refuse the config. Accept the old spelling.
			policy := caddyLBPolicy(p.LBPolicy)
			policyMap = map[string]any{"policy": policy}
			// v2.9.99: lb_header_field — header name for the 'header' sticky selection policy.
			if p.LBHeaderField != "" {
				policyMap["field"] = p.LBHeaderField
			}
			// v2.9.142: lb_random_choose_count — "choose" count for the random_choice policy.
			if p.LBRandomChooseCount > 0 && policy == "random_choose" {
				policyMap["choose"] = p.LBRandomChooseCount
			}
		}
		lbCfg := map[string]any{"selection_policy": policyMap}
		// v2.9.17: try_duration / try_interval for upstream retry timing.
		if p.LBTryDurationSec > 0 {
			lbCfg["try_duration"] = fmt.Sprintf("%ds", p.LBTryDurationSec)
		}
		if p.LBTryIntervalMS > 0 {
			lbCfg["try_interval"] = fmt.Sprintf("%dms", p.LBTryIntervalMS)
		}
		reverseProxy["load_balancing"] = lbCfg
	}
	needsTransport := p.ForwardScheme == "https" ||
		p.UpstreamTimeoutSec > 0 || p.ReadTimeoutSec > 0 || p.DialTimeoutSec > 0 || p.WriteTimeoutSec > 0 ||
		p.ResponseHeaderTimeoutSec > 0 || p.UpstreamMaxRespHeaderKB > 0 ||
		p.TLSHandshakeTimeoutSec > 0 || p.ExpectContinueTimeoutSec > 0 || p.UpstreamTLSCAPEMFile != "" ||
		p.KeepaliveDisabled || p.DialFallbackDelayMS > 0 || p.UpstreamNetwork != "" || p.DNSResolver != "" ||
		p.ForwardProxyURL != "" ||
		p.UpstreamReadBufferSizeKB > 0 || p.UpstreamWriteBufferSizeKB > 0 ||
		p.UpstreamTLSClientCertFile != "" || p.UpstreamLocalAddr != "" ||
		p.UpstreamTLSRenegotiation != "" || p.UpstreamTLSCurves != "" ||
		p.UpstreamTLSCAPEMInline != "" ||
		p.UpstreamTLSServerNameFromHost ||
		p.DisableUpstreamCompression // v2.12.52
	if needsTransport {
		transport := map[string]any{"protocol": "http"}
		// v2.12.52: emit `compression: false` to tell Caddy NOT to ask
		// the upstream for compressed responses. Useful when Caddy is
		// itself going to encode the response (e.g., the host has
		// `encode zstd gzip` set), so the upstream doesn't waste CPU
		// double-compressing already-compressed payloads.
		if p.DisableUpstreamCompression {
			transport["compression"] = false
		}
		if p.ForwardScheme == "https" {
			// v2.9.9: ssl_verify_upstream — when false (the default), skip TLS
			// verification so self-signed or internal CA certs are accepted.
			// When true, use the system trust store for proper verification.
			tlsCfg := map[string]any{}
			if !p.SSLVerifyUpstream {
				tlsCfg["insecure_skip_verify"] = true
			}
			if p.UpstreamSNI != "" {
				tlsCfg["server_name"] = p.UpstreamSNI
			}
			transport["tls"] = tlsCfg
		}
		// Timeout hierarchy: per-field overrides > combined upstream_timeout_sec.
		dialDur := p.UpstreamTimeoutSec
		if p.DialTimeoutSec > 0 {
			dialDur = p.DialTimeoutSec
		}
		if dialDur > 0 {
			transport["dial_timeout"] = fmt.Sprintf("%ds", dialDur)
		}
		// v2.9.29: ResponseHeaderTimeoutSec overrides UpstreamTimeoutSec for response_header_timeout.
		respHdrDur := p.UpstreamTimeoutSec
		if p.ResponseHeaderTimeoutSec > 0 {
			respHdrDur = p.ResponseHeaderTimeoutSec
		}
		if respHdrDur > 0 {
			transport["response_header_timeout"] = fmt.Sprintf("%ds", respHdrDur)
		}
		if p.ReadTimeoutSec > 0 {
			transport["read_timeout"] = fmt.Sprintf("%ds", p.ReadTimeoutSec)
		}
		// v2.9.22: write_timeout — time allowed to write the request body to upstream.
		if p.WriteTimeoutSec > 0 {
			transport["write_timeout"] = fmt.Sprintf("%ds", p.WriteTimeoutSec)
		}
		// v2.9.23: upstream TLS minimum version — merges into the tls sub-object.
		// T-0980: Caddy's upstream TLS config has no min_version field; writing it made
		// Caddy refuse the whole server config. No effect.
		_ = p.UpstreamTLSMinVersion
		// v2.9.59: upstream_tls_ca_pem_file — custom CA bundle for upstream TLS verification.
		if pemPathOK(p.UpstreamTLSCAPEMFile) { // T-1010
			tlsCfg, _ := transport["tls"].(map[string]any)
			if tlsCfg == nil {
				tlsCfg = map[string]any{}
			}
			tlsCfg["root_ca_pem_files"] = []any{p.UpstreamTLSCAPEMFile}
			transport["tls"] = tlsCfg
		}
		// v2.9.86/87: mutual TLS client certificate for upstream connections.
		// T-1010: Caddy needs both files; a pair with a bad path is left out.
		if pemPathOK(p.UpstreamTLSClientCertFile) && pemPathOK(p.UpstreamTLSClientKeyFile) {
			tlsCfg, _ := transport["tls"].(map[string]any)
			if tlsCfg == nil {
				tlsCfg = map[string]any{}
			}
			tlsCfg["client_certificate_file"] = p.UpstreamTLSClientCertFile
			tlsCfg["client_certificate_key_file"] = p.UpstreamTLSClientKeyFile
			transport["tls"] = tlsCfg
		}
		// v2.9.95: upstream_tls_renegotiation — TLS renegotiation policy for upstream connections.
		if caddyRenegotiation[p.UpstreamTLSRenegotiation] { // T-1010
			tlsCfg, _ := transport["tls"].(map[string]any)
			if tlsCfg == nil {
				tlsCfg = map[string]any{}
			}
			tlsCfg["renegotiation"] = p.UpstreamTLSRenegotiation
			transport["tls"] = tlsCfg
		}
		// v2.9.96: upstream_tls_curves — comma-separated TLS curve preferences for upstream connections.
		if p.UpstreamTLSCurves != "" {
			tlsCfg, _ := transport["tls"].(map[string]any)
			if tlsCfg == nil {
				tlsCfg = map[string]any{}
			}
			// T-1010: curves Caddy does not know are left out.
			if curves := keepListed(p.UpstreamTLSCurves, caddyTLSCurves); len(curves) > 0 {
				tlsCfg["curves"] = curves
			}
			transport["tls"] = tlsCfg
		}
		// v2.9.97: upstream_tls_max_version — maximum TLS version for upstream connections.
		// T-0980: Caddy's upstream TLS config has no max_version field; writing it made
		// Caddy refuse the whole server config. No effect.
		_ = p.UpstreamTLSMaxVersion
		// v2.9.98: upstream_tls_pins — pin the upstream certificate by SPKI SHA-256 fingerprint(s).
		// T-0980: Caddy's upstream TLS config has no pins field; writing it made
		// Caddy refuse the whole server config. No effect.
		_ = p.UpstreamTLSPins
		// v2.9.119: upstream_tls_cipher_suites — restrict cipher suites for upstream TLS connections.
		// T-0980: Caddy's upstream TLS config has no cipher_suites field; writing it made
		// Caddy refuse the whole server config. No effect.
		_ = p.UpstreamTLSCipherSuites
		// v2.9.125: upstream_tls_early_data — allow TLS 1.3 early data (0-RTT) for upstream connections.
		// T-0980: Caddy's upstream TLS config has no early_data field, so
		// writing it made Caddy refuse the whole server config. No effect.
		_ = p.UpstreamTLSEarlyData
		// v2.9.160: upstream_tls_ca_pem_inline — inline PEM CA certificate for upstream TLS verification.
		// T-0980: Caddy has no root_ca_pem; inline CAs go in root_ca_pool as
		// base64 DER. PEM blocks that are not certificates are skipped.
		if pool := pemToRootCAPool(p.UpstreamTLSCAPEMInline); len(pool) > 0 {
			tlsCfg, _ := transport["tls"].(map[string]any)
			if tlsCfg == nil {
				tlsCfg = map[string]any{}
			}
			tlsCfg["root_ca_pool"] = pool
			transport["tls"] = tlsCfg
		}
		// v2.9.153: upstream_tls_alpn — ALPN protocol list for upstream TLS connections.
		// T-0980: Caddy's upstream TLS config has no alpn field; writing it made
		// Caddy refuse the whole server config. No effect.
		_ = p.UpstreamTLSALPN
		// v2.9.166: upstream_tls_server_name_from_host — derive upstream TLS SNI from the Host header.
		if p.UpstreamTLSServerNameFromHost {
			tlsCfg, _ := transport["tls"].(map[string]any)
			if tlsCfg == nil {
				tlsCfg = map[string]any{}
			}
			tlsCfg["server_name"] = "{http.request.host}"
			transport["tls"] = tlsCfg
		}
		// v2.9.23: forward_proxy_url — chain outbound requests through an HTTP proxy.
		if forwardProxyURLOK(p.ForwardProxyURL) { // T-1010
			transport["forward_proxy_url"] = p.ForwardProxyURL
		}
		// v2.9.31: max_conn_duration — maximum lifetime of an upstream TCP connection.
		// T-0980: Caddy's http transport has no max_conn_duration; writing it
		// made Caddy refuse the whole server config. No effect.
		_ = p.MaxConnDurationSec
		// v2.9.42: upstream_max_resp_header_kb — limit response header bytes from upstream.
		if p.UpstreamMaxRespHeaderKB > 0 {
			transport["max_response_header_size"] = p.UpstreamMaxRespHeaderKB * 1024
		}
		// v2.9.60: keepalive_disabled — force every upstream request to use a new connection.
		if p.KeepaliveDisabled {
			transport["keep_alive"] = map[string]any{"enabled": false}
		}
		// v2.9.47: tls_handshake_timeout_sec — timeout for TLS handshake with upstream.
		// T-0980: Caddy reads this as tls.handshake_timeout, not
		// transport.tls_handshake_timeout. Only written when the upstream
		// already uses TLS, so it never turns TLS on for an http upstream.
		if p.TLSHandshakeTimeoutSec > 0 {
			if tlsCfg, ok := transport["tls"].(map[string]any); ok {
				tlsCfg["handshake_timeout"] = fmt.Sprintf("%ds", p.TLSHandshakeTimeoutSec)
			}
		}
		// v2.9.48: expect_continue_timeout_sec — wait for upstream 100-Continue response.
		if p.ExpectContinueTimeoutSec > 0 {
			transport["expect_continue_timeout"] = fmt.Sprintf("%ds", p.ExpectContinueTimeoutSec)
		}
		// v2.9.62: dial_fallback_delay_ms — time to wait before trying next upstream on dial failure.
		if p.DialFallbackDelayMS > 0 {
			transport["dial_fallback_delay"] = fmt.Sprintf("%dms", p.DialFallbackDelayMS)
		}
		// v2.9.63 ATTEMPTED to force IPv4/IPv6 by emitting `"network": "tcp4"`
		// into the transport. Turns out Caddy's http transport schema has no
		// `network` field — Caddy used to silently ignore it; current Caddy
		// versions reject the config with `json: unknown field "network"` at
		// /load validation, breaking every sync. The UpstreamNetwork field is
		// preserved on the model + form so the user's existing setting isn't
		// lost, but it's a no-op until we wire a working alternative (likely
		// via dial_address with explicit-family resolver or a custom dialer
		// module). v2.12.20.
		_ = p.UpstreamNetwork
		// v2.9.64: dns_resolver — custom DNS server for upstream hostname resolution.
		// v2.9.69: upstream_resolve_timeout_sec — timeout added to the resolver map.
		if p.DNSResolver != "" {
			resolver, _ := transport["resolver"].(map[string]any)
			if resolver == nil {
				resolver = map[string]any{}
			}
			resolver["addresses"] = []any{p.DNSResolver}
			// T-0980: Caddy's resolver has only `addresses`; the timeout
			// field made Caddy refuse the config. No effect.
			transport["resolver"] = resolver
		}
		// v2.9.70: upstream_read_buffer_size_kb — transport read buffer size.
		if p.UpstreamReadBufferSizeKB > 0 {
			transport["read_buffer_size"] = p.UpstreamReadBufferSizeKB * 1024
		}
		// v2.9.71: upstream_write_buffer_size_kb — transport write buffer size.
		if p.UpstreamWriteBufferSizeKB > 0 {
			transport["write_buffer_size"] = p.UpstreamWriteBufferSizeKB * 1024
		}
		// v2.9.94: upstream_local_addr — bind this local IP for upstream connections.
		if LocalAddrOK(p.UpstreamLocalAddr) { // T-1010
			transport["local_address"] = p.UpstreamLocalAddr
		}
		reverseProxy["transport"] = transport
	}
	// v2.9.32: decompress_response — decompress gzip/br upstream responses before
	// forwarding to the client (enables response-body transforms downstream).
	// T-0980: reverse_proxy has no decompress_response; writing it made
	// Caddy refuse the whole server config. No effect.
	_ = p.DecompressResponse
	// v2.9.4: active upstream health check.
	// T-1010: a probe URI Caddy cannot parse leaves the active check out.
	if probeURI := healthProbeURI(p); probeURI != "" {
		interval := p.HealthCheckIntervalSec
		if interval <= 0 {
			interval = 30
		}
		timeoutSec := p.HealthCheckTimeoutSec
		if timeoutSec <= 0 {
			timeoutSec = 5
		}
		// v2.9.219: health_check_query_params — append query string to the
		// probe URL. Lets you ping endpoints that expect e.g. ?token=xyz or
		// ?check=deep without baking it into HealthCheckURI itself (which
		// would conflate path with parameters).
		activeCheck := map[string]any{
			"uri":      probeURI,
			"interval": fmt.Sprintf("%ds", interval),
			"timeout":  fmt.Sprintf("%ds", timeoutSec),
		}
		if p.HealthCheckMethod != "" && p.HealthCheckMethod != "GET" {
			activeCheck["method"] = p.HealthCheckMethod
		}
		// v2.9.5: custom headers sent with each active health-check probe.
		if p.HealthCheckHeaders != "" && p.HealthCheckHeaders != "{}" {
			var hdrMap map[string]string
			if json.Unmarshal([]byte(p.HealthCheckHeaders), &hdrMap) == nil && len(hdrMap) > 0 {
				hdrs := map[string][]string{}
				for k, v := range hdrMap {
					hdrs[k] = []string{v}
				}
				activeCheck["headers"] = hdrs
			}
		}
		// v2.9.15: expected status code and response body regexp.
		if p.HealthCheckExpectStatus > 0 {
			activeCheck["expect_status"] = p.HealthCheckExpectStatus
		}
		if validRouteRegexp(p.HealthCheckExpectBody) { // T-0981 review: Caddy compiles it at load
			activeCheck["expect_body"] = p.HealthCheckExpectBody
		}
		if p.HealthCheckFollowRedirects {
			activeCheck["follow_redirects"] = true
		}
		// v2.9.43: health_check_port — probe on a different port than the traffic upstreams.
		if p.HealthCheckPort > 0 {
			activeCheck["port"] = p.HealthCheckPort
		}
		// v2.9.55: health_check_max_size_kb — cap response body bytes read during health probes.
		if p.HealthCheckMaxSizeKB > 0 {
			activeCheck["max_size"] = p.HealthCheckMaxSizeKB * 1024
		}
		// v2.9.75: health_check_body — request body sent with each probe request.
		if p.HealthCheckBody != "" {
			activeCheck["body"] = p.HealthCheckBody
		}
		// v2.9.85: health_check_content_type — Content-Type for health check probe requests.
		if p.HealthCheckContentType != "" {
			existing, _ := activeCheck["headers"].(map[string][]string)
			if existing == nil {
				existing = map[string][]string{}
			}
			existing["Content-Type"] = []string{p.HealthCheckContentType}
			activeCheck["headers"] = existing
		}
		// v2.9.111: health_check_host_override — Host header override for health check probes.
		if p.HealthCheckHostOverride != "" {
			existing, _ := activeCheck["headers"].(map[string][]string)
			if existing == nil {
				existing = map[string][]string{}
			}
			existing["Host"] = []string{p.HealthCheckHostOverride}
			activeCheck["headers"] = existing
		}
		// v2.9.180: health_check_user_agent — custom User-Agent for active health check probes.
		if p.HealthCheckUserAgent != "" {
			existing, _ := activeCheck["headers"].(map[string][]string)
			if existing == nil {
				existing = map[string][]string{}
			}
			existing["User-Agent"] = []string{p.HealthCheckUserAgent}
			activeCheck["headers"] = existing
		}
		// v2.9.241: health_check_basic_auth — "user:pass" credentials sent as
		// Basic Auth on every probe so endpoints behind auth (e.g. an admin
		// /healthz that requires login) can still be checked. Encoded once
		// here at config-build time; Caddy doesn't re-encode per probe.
		if p.HealthCheckBasicAuth != "" {
			existing, _ := activeCheck["headers"].(map[string][]string)
			if existing == nil {
				existing = map[string][]string{}
			}
			encoded := base64.StdEncoding.EncodeToString([]byte(p.HealthCheckBasicAuth))
			existing["Authorization"] = []string{"Basic " + encoded}
			activeCheck["headers"] = existing
		}
		// T-0980: Caddy's active health checks have no TLS options (they use
		// the proxy transport); these made Caddy refuse the config. No effect.
		_, _ = p.HealthCheckTLSServerName, p.HealthCheckTLSInsecureSkipVerify
		reverseProxy["health_checks"] = map[string]any{
			"active": activeCheck,
		}
	}

	// v2.9.5: passive health check — detect failures in live traffic without
	// sending dedicated probe requests.
	if p.PassiveFailDurationSec > 0 || p.PassiveMaxFails > 0 || p.PassiveUnhealthyLatencyMS > 0 || p.PassiveUnhealthyStatusCodes != "" || p.PassiveUnhealthyCount > 0 {
		passive := map[string]any{}
		if p.PassiveFailDurationSec > 0 {
			passive["fail_duration"] = fmt.Sprintf("%ds", p.PassiveFailDurationSec)
		}
		if p.PassiveMaxFails > 0 {
			passive["max_fails"] = p.PassiveMaxFails
		}
		// v2.9.46: passive_unhealthy_latency_ms — flag upstream unhealthy above this latency.
		if p.PassiveUnhealthyLatencyMS > 0 {
			passive["unhealthy_latency"] = fmt.Sprintf("%dms", p.PassiveUnhealthyLatencyMS)
		}
		// v2.9.84: passive_unhealthy_status_codes — specific HTTP codes that trigger passive unhealthy.
		if p.PassiveUnhealthyStatusCodes != "" {
			var codes []any
			for _, s := range strings.Split(p.PassiveUnhealthyStatusCodes, ",") {
				s = strings.TrimSpace(s)
				if code, err := strconv.Atoi(s); err == nil && code >= 100 && code <= 599 {
					codes = append(codes, code)
				}
			}
			if len(codes) > 0 {
				passive["unhealthy_status"] = codes
			}
		}
		// v2.9.130: passive_unhealthy_count — flag upstream overloaded above this many concurrent requests.
		if p.PassiveUnhealthyCount > 0 {
			passive["unhealthy_request_count"] = p.PassiveUnhealthyCount
		}
		if hc, ok := reverseProxy["health_checks"].(map[string]any); ok {
			hc["passive"] = passive
		} else {
			reverseProxy["health_checks"] = map[string]any{"passive": passive}
		}
	}

	// Configure upstream retry on failure.
	if p.UpstreamRetries > 0 {
		lb, _ := reverseProxy["load_balancing"].(map[string]any)
		if lb == nil {
			lb = map[string]any{}
		}
		if p.UpstreamRetries > 0 {
			lb["retries"] = p.UpstreamRetries
		}
		// T-0980: Caddy's load_balancing has no retry_status_codes (retries are
		// for failed connections or retry_match request matchers); it made Caddy
		// refuse the config. No effect.
		_ = p.RetryStatusCodes
		// T-0980: Caddy's load_balancing has no retry_on; writing it made Caddy
		// refuse the whole server config. No effect.
		_ = p.LBRetryOn
		reverseProxy["load_balancing"] = lb
	}

	// v2.9.4: keepalive connection pooling.
	// v2.9.14: also triggered when only idle timeout is set (KeepaliveConns may be 0).
	// Merge into transport if it already exists (set by ForwardScheme==https or UpstreamTimeoutSec>0).
	if p.KeepaliveConns > 0 || p.KeepaliveIdleTimeoutSec > 0 {
		transport, _ := reverseProxy["transport"].(map[string]any)
		if transport == nil {
			transport = map[string]any{"protocol": "http"}
		}
		idleTimeout := "90s"
		if p.KeepaliveIdleTimeoutSec > 0 {
			idleTimeout = fmt.Sprintf("%ds", p.KeepaliveIdleTimeoutSec)
		}
		ka := map[string]any{
			"enabled":      true,
			"idle_timeout": idleTimeout,
		}
		if p.KeepaliveConns > 0 {
			ka["max_idle_conns_per_host"] = p.KeepaliveConns
		}
		transport["keep_alive"] = ka
		reverseProxy["transport"] = transport
	}

	// max_conns_per_host is a field of the http transport itself, not of
	// keep_alive (Caddy rejects keep_alive.max_conns_per_host as an unknown
	// field, which fails validation of the whole server config).
	if p.MaxConnsPerHost > 0 {
		transport, _ := reverseProxy["transport"].(map[string]any)
		if transport == nil {
			transport = map[string]any{"protocol": "http"}
		}
		transport["max_conns_per_host"] = p.MaxConnsPerHost
		reverseProxy["transport"] = transport
	}

	// v2.9.50/51: upstream keepalive pool — max total idle conns and probe interval.
	//
	// UpstreamKeepaliveProbes (v2.9.115) and UpstreamKeepaliveMaxLifetimeSec
	// (v2.9.158) are NOT written: Caddy's http transport has no TCP probe
	// count and no connection lifetime option, and the keys this used to
	// write (keep_alive.probes, keep_alive.maximum_connection_lifetime) are
	// unknown fields that made Caddy refuse the whole config. The stored
	// values are kept so nothing is lost, and the form says they have no
	// effect.
	if p.UpstreamMaxIdleConns > 0 || p.UpstreamKeepAliveProbeIntervalSec > 0 {
		transport, _ := reverseProxy["transport"].(map[string]any)
		if transport == nil {
			transport = map[string]any{"protocol": "http"}
		}
		keepAlive, _ := transport["keep_alive"].(map[string]any)
		if keepAlive == nil {
			keepAlive = map[string]any{"enabled": true}
		}
		if p.UpstreamMaxIdleConns > 0 {
			keepAlive["max_idle_conns"] = p.UpstreamMaxIdleConns
		}
		if p.UpstreamKeepAliveProbeIntervalSec > 0 {
			keepAlive["probe_interval"] = fmt.Sprintf("%ds", p.UpstreamKeepAliveProbeIntervalSec)
		}
		transport["keep_alive"] = keepAlive
		reverseProxy["transport"] = transport
	}

	if p.ForceHTTP1 {
		transport, _ := reverseProxy["transport"].(map[string]any)
		if transport == nil {
			transport = map[string]any{"protocol": "http"}
		}
		transport["versions"] = []any{"1.1"}
		reverseProxy["transport"] = transport
	}

	// v2.9.5: H2C (HTTP/2 cleartext) transport — useful for gRPC backends that
	// don't use TLS. Sets the allowed versions to "h2c" and "2" so Caddy
	// upgrades the upstream connection without requiring SSL.
	if p.H2CEnabled {
		transport, _ := reverseProxy["transport"].(map[string]any)
		if transport == nil {
			transport = map[string]any{"protocol": "http"}
		}
		transport["versions"] = []any{"h2c", "2"}
		reverseProxy["transport"] = transport
	}

	// v2.9.74: upstream_http_versions — explicit HTTP version list for upstream transport.
	// Only applied when ForceHTTP1 and H2CEnabled are both false; those two flags
	// take priority if set alongside this field.
	if p.UpstreamHTTPVersions != "" && !p.ForceHTTP1 && !p.H2CEnabled {
		transport, _ := reverseProxy["transport"].(map[string]any)
		if transport == nil {
			transport = map[string]any{"protocol": "http"}
		}
		// T-1010: versions Caddy does not know are left out.
		if versions := keepListed(p.UpstreamHTTPVersions, caddyHTTPVersions); len(versions) > 0 {
			transport["versions"] = versions
		}
		reverseProxy["transport"] = transport
	}
	// v2.9.5: PROXY protocol — tell Caddy to prepend a PROXY protocol header
	// on the upstream TCP connection so the backend sees the real client IP.
	if p.ProxyProtocol == "v1" || p.ProxyProtocol == "v2" {
		transport, _ := reverseProxy["transport"].(map[string]any)
		if transport == nil {
			transport = map[string]any{"protocol": "http"}
		}
		transport["proxy_protocol"] = p.ProxyProtocol
		reverseProxy["transport"] = transport
	}

	if p.WebsocketSupport {
		reverseProxy["headers"] = map[string]any{
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Host":  []any{"{http.request.host}"},
					"X-Forwarded-Proto": []any{"{http.request.scheme}"},
				},
			},
		}
	}

	// v2.9.7: upstream Host header override — lets the operator send a different
	// Host to the backend than the one the client used (e.g. for SaaS/CDN SNI routing).
	if p.UpstreamHostOverride != "" {
		hdrCfg, _ := reverseProxy["headers"].(map[string]any)
		if hdrCfg == nil {
			hdrCfg = map[string]any{}
		}
		reqHdr, _ := hdrCfg["request"].(map[string]any)
		if reqHdr == nil {
			reqHdr = map[string]any{}
		}
		setHdr, _ := reqHdr["set"].(map[string]any)
		if setHdr == nil {
			setHdr = map[string]any{}
		}
		setHdr["Host"] = []any{p.UpstreamHostOverride}
		reqHdr["set"] = setHdr
		hdrCfg["request"] = reqHdr
		reverseProxy["headers"] = hdrCfg
	}

	// v2.9.18: forward real client IP as X-Real-IP header to the upstream.
	// Uses {http.request.remote.host} so it's the actual TCP connection IP,
	// not what's in X-Forwarded-For (which can be spoofed by untrusted clients).
	if p.ForwardClientIP {
		hdrCfg, _ := reverseProxy["headers"].(map[string]any)
		if hdrCfg == nil {
			hdrCfg = map[string]any{}
		}
		reqHdr, _ := hdrCfg["request"].(map[string]any)
		if reqHdr == nil {
			reqHdr = map[string]any{}
		}
		setHdr, _ := reqHdr["set"].(map[string]any)
		if setHdr == nil {
			setHdr = map[string]any{}
		}
		setHdr["X-Real-IP"] = []any{"{http.request.remote.host}"}
		reqHdr["set"] = setHdr
		hdrCfg["request"] = reqHdr
		reverseProxy["headers"] = hdrCfg
	}

	// v2.9.8: request body buffering — buffer the upstream request body before
	// forwarding. Useful for backends that require Content-Length or don't
	// support chunked transfer. Value is in KB; Caddy uses bytes.
	if p.RequestBuffersKB > 0 {
		reverseProxy["request_buffers"] = p.RequestBuffersKB * 1024
	}

	// v2.9.6: flush_immediate — set flush_interval to -1 so that streaming
	// responses (SSE, chunked transfer) are forwarded immediately to the client
	// rather than being buffered by Caddy.
	if p.FlushImmediate {
		reverseProxy["flush_interval"] = -1
	}
	// v2.9.116: upstream_flush_interval_ms — explicit flush_interval override in ms.
	// Takes precedence over FlushImmediate when non-zero. Negative values are allowed (-1 = immediate).
	if p.UpstreamFlushIntervalMS != 0 {
		reverseProxy["flush_interval"] = p.UpstreamFlushIntervalMS * int(time.Millisecond)
	}

	// v2.9.6: buffer_responses — buffer the full upstream response body before
	// forwarding it to the client. Useful when the upstream is slow and you want
	// to free the upstream connection quickly.
	// T-0980: Caddy dropped buffer_responses / max_buffer_size; both made it
	// refuse the whole server config. The current field is response_buffers
	// (bytes, -1 = unlimited). BufferResponses maps to it, capped by
	// MaxBufferSizeKB. ResponseBuffersKB (below) sets the same field and wins.
	if p.BufferResponses {
		if p.MaxBufferSizeKB > 0 {
			reverseProxy["response_buffers"] = p.MaxBufferSizeKB * 1024
		} else {
			// T-0981 review: never -1. Unlimited buffering lets one large
			// response use up Caddy's memory (Caddy logs "UNLIMITED
			// BUFFERING" on load). Past the cap Caddy streams the rest, so
			// a cap never cuts a response short.
			reverseProxy["response_buffers"] = defaultResponseBufferBytes
		}
	}
	// v2.9.49: response_buffers_kb — the same Caddy field as Buffer Full
	// Response: up to N KB of each upstream response is buffered before it is
	// sent. When set, it wins over Buffer Full Response.
	if p.ResponseBuffersKB > 0 {
		reverseProxy["response_buffers"] = p.ResponseBuffersKB * 1024
	}

	// v2.9.6: per-host trusted proxies — override which upstream IP ranges are
	// trusted to supply X-Forwarded-For / X-Real-IP headers.
	if p.TrustedProxies != "" {
		if tpRanges := trustedProxyList(p.TrustedProxies); len(tpRanges) > 0 {
			// T-0980: reverse_proxy.trusted_proxies is a plain list of
			// CIDRs; the {source,ranges} object made Caddy refuse the config.
			// T-0981 review: private_ranges is expanded and entries Caddy
			// would refuse are left out (the form refuses them on save).
			reverseProxy["trusted_proxies"] = tpRanges
		}
	}

	handlers := []any{}
	// v2.61.0: Coraza WAF from the host's middleware profile. First in the chain,
	// so an attack is refused before authentication, rewrites or the upstream.
	if p.WAF != nil && (p.WAF.Mode == models.WAFModeBlock || p.WAF.Mode == models.WAFModeDetect) {
		handlers = append(handlers, BuildWAFHandler(p.WAF))
	}
	// v2.9.34: www redirect — inject a subroute that redirects between the
	// www and bare forms of each domain before any other handler fires.
	if p.WWWRedirect != "" {
		var redirectRoutes []any
		for _, d := range domains {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			var fromDomain, toDomain string
			switch p.WWWRedirect {
			case "to_www":
				if !strings.HasPrefix(d, "www.") {
					fromDomain = d
					toDomain = "www." + d
				}
			case "to_bare":
				if strings.HasPrefix(d, "www.") {
					fromDomain = d
					toDomain = strings.TrimPrefix(d, "www.")
				}
			}
			if fromDomain != "" {
				redirectRoutes = append(redirectRoutes, map[string]any{
					"match": []any{map[string]any{"host": []any{fromDomain}}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 301,
						"headers": map[string]any{
							"Location": []any{"{http.request.scheme}://" + toDomain + "{http.request.uri}"},
						},
					}},
					"terminal": true,
				})
			}
		}
		if len(redirectRoutes) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes":  redirectRoutes,
			})
		}
	}
	// v2.9.61: trailing_slash_redirect — auto-redirect for trailing slash normalisation.
	// Both directions build Location from the path_regexp capture, which Caddy
	// takes from the CLEANED path (doubled slashes merged), and both patterns
	// refuse a path whose first segment could make the Location leave this
	// host. See trailingSlashAddPattern. T-1090, T-1096.
	if p.TrailingSlashRedirect == "add" {
		// Redirect /path → /path/ when path has no extension and no trailing slash.
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"path_regexp": map[string]any{
							"pattern": trailingSlashAddPattern,
						},
						// T-1129: the capture is the decoded path, so "/a%2Fb/"
						// would redirect to "/a/b", another resource. Skip any
						// path whose raw form has an encoded slash.
						"not": trailingSlashEncodedSlashNot(),
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 301,
						"headers": map[string]any{
							// T-1096: the cleaned-path capture, never the raw
							// {http.request.uri.path} ("//evil" gave "//evil/");
							// "?" kept before the query.
							"Location": []any{"{http.regexp.1}/{http.request.uri.prefixed_query}"},
						},
					}},
					"terminal": true,
				},
			},
		})
	} else if p.TrailingSlashRedirect == "remove" {
		// Redirect /path/ → /path when path ends with / but is not the root.
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"path_regexp": map[string]any{
							"pattern": trailingSlashRemovePattern,
						},
						// T-1129: the capture is the decoded path, so "/a%2Fb/"
						// would redirect to "/a/b", another resource. Skip any
						// path whose raw form has an encoded slash.
						"not": trailingSlashEncodedSlashNot(),
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 301,
						"headers": map[string]any{
							"Location": []any{"{http.regexp.1}{http.request.uri.prefixed_query}"}, // T-1090: unnamed path_regexp sets {http.regexp.1}; T-1096: keep the query
						},
					}},
					"terminal": true,
				},
			},
		})
	}
	if p.BlockCommonExploits {
		handlers = append(handlers, ExploitBlockerSubroute())
	}
	// v2.9.7: dotfile blocking — return 403 for any request whose path contains
	// a segment beginning with "." (e.g. /.env, /.git/config, /.htaccess).
	if p.DenyDotfiles {
		handlers = append(handlers, denyDotfilesSubroute())
	}
	// v2.9.10: block requests with no User-Agent header.
	if p.BlockEmptyUserAgent {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"not": []any{map[string]any{
							"header_regexp": map[string]any{
								"User-Agent": map[string]any{"pattern": "."},
							},
						}},
					}},
					"handle":   []any{denyForbidden()},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.10: API key header authentication — reject requests that don't carry
	// the expected header value. The key is stored in plaintext in the DB.
	if p.APIKeyHeader != "" && p.APIKeyValue != "" {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"not": []any{map[string]any{
							"header": map[string]any{
								p.APIKeyHeader: []any{p.APIKeyValue},
							},
						}},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 401,
						"body":        "Unauthorized",
					}},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.25: blocked_methods — reject specific HTTP methods with 405 before anything else.
	if p.BlockedMethods != "" {
		var methods []any
		for _, m := range strings.Split(p.BlockedMethods, ",") {
			m = strings.TrimSpace(strings.ToUpper(m))
			if m != "" {
				methods = append(methods, m)
			}
		}
		if len(methods) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match":    []any{map[string]any{"method": methods}},
						"handle":   []any{denyResponse(405, "405 Method Not Allowed", nil)},
						"terminal": true,
					},
				},
			})
		}
	}
	// v2.9.41: allowed_methods — reject methods NOT in the allowlist with 405.
	// Runs after blocked_methods so an explicit deny always wins.
	if p.AllowedMethods != "" {
		var allowed []any
		for _, m := range strings.Split(p.AllowedMethods, ",") {
			m = strings.TrimSpace(strings.ToUpper(m))
			if m != "" {
				allowed = append(allowed, m)
			}
		}
		if len(allowed) > 0 {
			// Build a "not" matcher: match any method NOT in the allowed list → 405.
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match":    []any{map[string]any{"not": []any{map[string]any{"method": allowed}}}},
						"handle":   []any{denyResponse(405, "405 Method Not Allowed", map[string]any{"Allow": []any{strings.Join(methodStrings(allowed), ", ")}})},
						"terminal": true,
					},
				},
			})
		}
	}
	// v2.9.5: IP blocklist — deny requests from specific CIDR ranges before
	// the allowlist check so blocklisted IPs are always rejected.
	if p.IPBlocklist != "" {
		// T-1010: entries Caddy cannot parse are left out (the form refuses them).
		if blockRanges, _ := clientIPRanges(p.IPBlocklist); len(blockRanges) > 0 {
			handlers = append(handlers, ipBlocklistSubroute(blockRanges))
		}
	}
	// v2.9.88: block_private_ips — reject requests from RFC 1918 / loopback ranges.
	if p.BlockPrivateIPs {
		privateRanges := []string{
			"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
			"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
			"::1/128", "fc00::/7", "fe80::/10",
		}
		handlers = append(handlers, ipBlocklistSubroute(privateRanges))
	}
	// Feature C: prepend IP allowlist subroute if access_list is set.
	if p.AccessList != "" {
		handlers = append(handlers, accessListHandler(p.AccessList)...)
	}
	// v2.51.0 (issue #102): per-host rate limiting via caddy-ratelimit. Keyed by
	// client IP (honours trusted_proxies), sliding window; excess requests get a
	// 429. Placed after the block/allowlist gates so only permitted traffic is
	// counted. Requires the caddy-ratelimit module in the running Caddy build —
	// the pre-save validation rejects enabling it on a build without the module.
	//
	// T-1088: the client IP is the request variable client_ip, which Caddy's
	// server sets for every request (RateLimitClientKey). v2.51.0 to v2.69.3
	// keyed on {http.request.client_ip}, a placeholder Caddy does not have
	// (modules/caddyhttp/replacer.go): it expanded to "", so every client
	// shared one bucket and any one client could make the host answer 429
	// to all of them.
	if p.RateLimitEnabled && p.RateLimitEvents > 0 && p.RateLimitWindowSec > 0 {
		handlers = append(handlers, map[string]any{
			"handler": "rate_limit",
			"rate_limits": map[string]any{
				fmt.Sprintf("caddyui_rl_%d", p.ID): map[string]any{
					"key":    RateLimitClientKey,
					"window": fmt.Sprintf("%ds", p.RateLimitWindowSec),
					// T-1091: memory per client address.
					"max_events": min(p.RateLimitEvents, MaxRateLimitEvents),
				},
			},
		})
	}
	// v2.9.155: block_query_params — deny requests containing any of the listed query parameter names (403).
	if p.BlockQueryParams != "" {
		for _, param := range strings.Split(p.BlockQueryParams, ",") {
			param = strings.TrimSpace(param)
			if param == "" {
				continue
			}
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{map[string]any{
					"match": []any{map[string]any{
						"query": map[string]any{param: []any{"*"}},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 403,
						"body":        "Forbidden\n",
					}},
					"terminal": true,
				}},
			})
		}
	}
	// v2.9.146: deny_path_regexp — reject requests whose full path matches a custom regex (403).
	if validRouteRegexp(p.DenyPathRegexp) {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{map[string]any{
				"match": []any{map[string]any{
					"path_regexp": map[string]any{"pattern": p.DenyPathRegexp},
				}},
				"handle": []any{map[string]any{
					"handler":     "static_response",
					"status_code": 403,
					"body":        "Forbidden\n",
				}},
				"terminal": true,
			}},
		})
	}
	// v2.9.101: deny_extensions — block requests whose path ends with any listed extension (403).
	if p.DenyExtensions != "" {
		var exts []string
		for _, ext := range strings.Split(p.DenyExtensions, ",") {
			ext = strings.TrimSpace(ext)
			if ext == "" {
				continue
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			exts = append(exts, regexp.QuoteMeta(ext))
		}
		if len(exts) > 0 {
			pattern := "(?i)(" + strings.Join(exts, "|") + ")$"
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{map[string]any{
					"match": []any{map[string]any{
						"path_regexp": map[string]any{"pattern": pattern},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 403,
						"body":        "Forbidden\n",
					}},
					"terminal": true,
				}},
			})
		}
	}
	// v2.9.0: response compression — gzip/zstd encode handler. Must precede
	// the reverse_proxy handler so it can wrap the ResponseWriter.
	// v2.9.18: minimum_length skips compression for small responses.
	if p.CompressionEnabled {
		// v2.9.37: per-algorithm config objects allow setting compression level.
		gzipCfg := map[string]any{}
		zstdCfg := map[string]any{}
		if p.CompressionLevel > 0 {
			gzipCfg["level"] = p.CompressionLevel
			// T-0980: Caddy's zstd level is a named preset, not a number.
			zstdCfg["level"] = zstdLevel(p.CompressionLevel)
		}
		encodings := map[string]any{"gzip": gzipCfg, "zstd": zstdCfg}
		// T-0980: neither Caddy nor the caddyui-caddy image has a brotli
		// encoder; "br" made Caddy refuse the config. No effect.
		_ = p.EnableBrotli
		preferOrder := []any{"zstd", "gzip"}
		if p.CompressionPreferGzip {
			preferOrder = []any{"gzip", "zstd"}
		}
		encHandler := map[string]any{
			"handler":   "encode",
			"encodings": encodings,
			"prefer":    preferOrder,
		}
		if p.CompressionMinSizeKB > 0 {
			encHandler["minimum_length"] = p.CompressionMinSizeKB * 1024
		}
		// v2.9.138: compression_exclude_regexp — skip compression for paths matching this regexp.
		// Wrap the encode handler in a subroute that fires only for non-matching paths.
		if validRouteRegexp(p.CompressionExcludeRegexp) {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{map[string]any{
					"match": []any{map[string]any{
						"not": []any{map[string]any{
							"path_regexp": map[string]any{"pattern": p.CompressionExcludeRegexp},
						}},
					}},
					"handle": []any{encHandler},
				}},
			})
		} else {
			handlers = append(handlers, encHandler)
		}
	}
	// v2.9.0: security response headers bundle. Added as a headers handler
	// before reverse_proxy so the headers appear on every upstream response.
	if p.SecurityHeadersEnabled {
		hstsDur := 31536000 // default: 1 year
		if p.HSTSMaxAgeSec > 0 {
			hstsDur = p.HSTSMaxAgeSec
		}
		hsts := fmt.Sprintf("max-age=%d", hstsDur)
		if p.HSTSIncludeSubdomains {
			hsts += "; includeSubDomains"
		}
		if p.HSTSPreload {
			hsts += "; preload"
		}
		xfo := "SAMEORIGIN"
		if p.XFrameOptions != "" {
			xfo = p.XFrameOptions
		}
		rp := "strict-origin-when-cross-origin"
		if p.ReferrerPolicy != "" {
			rp = p.ReferrerPolicy
		}
		secHdrs := map[string]any{
			"Strict-Transport-Security": []any{hsts},
			"X-Frame-Options":           []any{xfo},
			"X-Content-Type-Options":    []any{"nosniff"},
			"Referrer-Policy":           []any{rp},
			"X-XSS-Protection":          []any{"1; mode=block"},
		}
		// v2.9.11: Permissions-Policy — modern replacement for Feature-Policy.
		if p.PermissionsPolicy != "" {
			secHdrs["Permissions-Policy"] = []any{p.PermissionsPolicy}
		}
		// v2.12.16: respect Settings → "Globally stripped response headers"
		// even when the per-host SecurityHeaders bundle is on. Without this,
		// the bundle's set re-adds X-Frame-Options (or whatever) right after
		// the v2.9.168 strip handler tries to remove it. Empty bundle after
		// filtering = no handler emitted at all (skip the whole block).
		// v2.45.2: the per-host response-strip list gets the same treatment.
		// Its delete handler runs *before* the bundle's deferred set (later
		// handlers wrap the ResponseWriter innermost), so a host that strips
		// X-Frame-Options while the bundle is on would otherwise get
		// SAMEORIGIN back. Before v2.45.2 the bundle's own delete hid this by
		// removing every header anyway.
		//
		// Reads the canonical strip_resp_headers field. This precedence was
		// originally wired to the duplicate strip_response_headers column;
		// consolidating the two columns moved it here, so the behaviour is
		// unchanged for users of either box.
		stripNames := append([]string{}, p.GlobalStripHeaders...)
		stripNames = append(stripNames, p.StripRespHeaderList()...)
		for _, name := range stripNames {
			for k := range secHdrs {
				if strings.EqualFold(k, name) {
					delete(secHdrs, k)
				}
			}
		}
		// v2.10.4 added a `delete` of every bundle header alongside the `set`,
		// believing Caddy applied delete before set. It does the opposite:
		// Caddy's HeaderOps.ApplyTo runs add, set, then delete, so a handler
		// that both sets and deletes the same name ends with the header
		// absent. Every host with the bundle on shipped *no* HSTS /
		// X-Frame-Options / X-Content-Type-Options / Referrer-Policy at all
		// (verified against Caddy 2.11.2). `set` alone replaces any
		// upstream value, so it is the whole fix (v2.45.2).
		// v2.12.16: skip the whole handler if the global-strip filter
		// removed every entry — emitting an empty set block is noise.
		if len(secHdrs) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"response": map[string]any{
					"set": secHdrs,
				},
			})
		}
	} else if p.PermissionsPolicy != "" {
		// Even without the full security bundle, still inject Permissions-Policy alone.
		// v2.10.5: delete+set so an upstream-set value doesn't pile up alongside ours.
		// v2.45.2: the `delete` was dropped — Caddy applies delete after set, which removed the header entirely; `set` alone replaces any upstream value.
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{"Permissions-Policy": []any{p.PermissionsPolicy}},
			},
		})
	}
	// v2.9.5: Content-Security-Policy header — injected independently of
	// SecurityHeadersEnabled so it can be set without enabling the full bundle.
	if p.CSPHeader != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Content-Security-Policy": []any{p.CSPHeader},
				},
			},
		})
	}
	// v2.9.14: Content-Security-Policy-Report-Only — report violations without
	// blocking, useful for testing a new policy before enforcing it.
	if p.CSPReportOnly != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Content-Security-Policy-Report-Only": []any{p.CSPReportOnly},
				},
			},
		})
	}
	// v2.9.1: custom request headers — added to/deleted from the upstream request.
	// v2.9.35: strip_req_headers merged in as additional deletes.
	if reqHeaders := p.CustomReqHeaderMap(); len(reqHeaders) > 0 || p.StripReqHeaders != "" {
		setReq := map[string]any{}
		deleteReq := []any{}
		// v2.30.0: iterate in sorted key order. "delete" is a JSON array, so a
		// raw map range emitted its entries in a different order on every
		// call, making an unchanged host look changed to Caddy on every sync.
		// (JSON *objects* like setReq are safe — encoding/json sorts keys.)
		for _, k := range sortedKeys(reqHeaders) {
			if v := reqHeaders[k]; v == "" {
				deleteReq = append(deleteReq, k)
			} else {
				setReq[k] = []any{v}
			}
		}
		for _, h := range p.StripReqHeaderList() {
			deleteReq = append(deleteReq, h)
		}
		reqOp := map[string]any{}
		if len(setReq) > 0 {
			reqOp["set"] = setReq
		}
		if len(deleteReq) > 0 {
			reqOp["delete"] = deleteReq
		}
		if len(reqOp) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"request": reqOp,
			})
		}
	}
	// v2.9.1: custom response headers — added to/deleted from the response.
	if respHeaders := p.CustomRespHeaderMap(); len(respHeaders) > 0 {
		setResp := map[string]any{}
		deleteResp := []any{}
		// v2.30.0: sorted iteration, same reason as the request block above.
		for _, k := range sortedKeys(respHeaders) {
			if v := respHeaders[k]; v == "" {
				deleteResp = append(deleteResp, k)
			} else {
				setResp[k] = []any{v}
			}
		}
		respOp := map[string]any{}
		if len(setResp) > 0 {
			respOp["set"] = setResp
		}
		if len(deleteResp) > 0 {
			respOp["delete"] = deleteResp
		}
		if len(respOp) > 0 {
			handlers = append(handlers, map[string]any{
				"handler":  "headers",
				"response": respOp,
			})
		}
	}
	// v2.9.127: req_header_rename — rename request headers before forwarding ("OldName: NewName" per line).
	// Implemented as: delete old name, set new name = {http.request.header.OldName}.
	if p.ReqHeaderRename != "" {
		type renameRule struct{ from, to string }
		var rules []renameRule
		for _, line := range strings.Split(p.ReqHeaderRename, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.IndexByte(line, ':'); idx > 0 {
				from := strings.TrimSpace(line[:idx])
				to := strings.TrimSpace(line[idx+1:])
				if from != "" && to != "" {
					rules = append(rules, renameRule{from: from, to: to})
				}
			}
		}
		if len(rules) > 0 {
			setMap := map[string]any{}
			deleteList := []any{}
			for _, r := range rules {
				setMap[r.to] = []any{"{http.request.header." + r.from + "}"}
				deleteList = append(deleteList, r.from)
			}
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"request": map[string]any{
					"set":    setMap,
					"delete": deleteList,
				},
			})
		}
	}
	// v2.9.77: http_basic_auth_upstream — inject Authorization: Basic header for upstream auth.
	if p.HTTPBasicAuthUpstream != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(p.HTTPBasicAuthUpstream))
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"Authorization": []any{"Basic " + encoded},
				},
			},
		})
	}
	// v2.9.72: req_header_replace — regex-based value replacement on request headers.
	if p.ReqHeaderReplace != "" {
		if rules := parseHeaderReplaceRules(p.ReqHeaderReplace); len(rules) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"request": map[string]any{"replace": rules},
			})
		}
	}
	// v2.9.73: resp_header_replace — regex-based value replacement on response headers.
	if p.RespHeaderReplace != "" {
		if rules := parseHeaderReplaceRules(p.RespHeaderReplace); len(rules) > 0 {
			handlers = append(handlers, map[string]any{
				"handler":  "headers",
				"response": map[string]any{"replace": rules},
			})
		}
	}
	// v2.9.90: vary_header — set Vary response header for CDN/caching control.
	if p.VaryHeader != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Vary": []any{p.VaryHeader},
				},
			},
		})
	}
	// v2.9.91: strip_etag — delete ETag response header from upstream responses.
	if p.StripETag {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"delete": []any{"ETag"},
			},
		})
	}
	// v2.9.161: add_server_timing_header — inject standard Server-Timing response header with upstream duration.
	if p.AddServerTimingHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Server-Timing": []any{"upstream;dur={http.reverse_proxy.upstream.duration}"},
				},
			},
		})
	}
	// v2.9.105: add_upstream_timing_header — inject X-Upstream-Time response header with upstream latency.
	if p.AddUpstreamTimingHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Upstream-Time": []any{"{http.reverse_proxy.upstream.duration}"},
				},
			},
		})
	}
	// v2.9.126: add_via_header — add Via response header identifying this proxy (1.1 caddy).
	if p.AddViaHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"add": map[string]any{
					"Via": []any{"1.1 caddy"},
				},
			},
		})
	}
	// v2.9.132: add_timing_allow_origin — set Timing-Allow-Origin header to enable Resource Timing API.
	if p.AddTimingAllowOrigin != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Timing-Allow-Origin": []any{p.AddTimingAllowOrigin},
				},
			},
		})
	}
	// v2.9.134: cross_origin_opener_policy — isolate browsing context from cross-origin documents.
	if p.CrossOriginOpenerPolicy != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Cross-Origin-Opener-Policy": []any{p.CrossOriginOpenerPolicy},
				},
			},
		})
	}
	// v2.9.135: cross_origin_resource_policy — control which origins can include this resource.
	if p.CrossOriginResourcePolicy != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Cross-Origin-Resource-Policy": []any{p.CrossOriginResourcePolicy},
				},
			},
		})
	}
	// v2.9.136: cross_origin_embedder_policy — require CORP for embedded sub-resources.
	if p.CrossOriginEmbedderPolicy != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Cross-Origin-Embedder-Policy": []any{p.CrossOriginEmbedderPolicy},
				},
			},
		})
	}
	// v2.9.106: strip_server_header — delete Server response header from upstream replies.
	if p.StripServerHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"delete": []any{"Server"},
			},
		})
	}
	// v2.9.162: add_clear_site_data — set Clear-Site-Data response header (e.g. "cache","cookies","storage").
	if p.AddClearSiteData != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Clear-Site-Data": []any{p.AddClearSiteData},
				},
			},
		})
	}
	// v2.9.163: add_x_dns_prefetch_control — set X-DNS-Prefetch-Control: off to prevent DNS prefetching.
	if p.AddXDNSPrefetchControl {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-DNS-Prefetch-Control": []any{"off"},
				},
			},
		})
	}
	// v2.9.164: add_accept_ranges — set Accept-Ranges: bytes to signal byte-range support.
	if p.AddAcceptRanges {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Accept-Ranges": []any{"bytes"},
				},
			},
		})
	}
	// v2.9.165: add_content_disposition — set Content-Disposition response header.
	if p.AddContentDisposition != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Content-Disposition": []any{p.AddContentDisposition},
				},
			},
		})
	}
	// v2.9.167: add_x_permitted_cross_domain_policies — set X-Permitted-Cross-Domain-Policies response header.
	if p.AddXPermittedCrossDomainPolicies != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Permitted-Cross-Domain-Policies": []any{p.AddXPermittedCrossDomainPolicies},
				},
			},
		})
	}
	// v2.9.168 added a second strip-response-headers handler here, reading the
	// duplicate strip_response_headers column. Both it and the v2.9.35
	// strip_resp_headers handler below emitted a deferred response-delete list
	// ahead of reverse_proxy, so the config carried two directives for one
	// setting. The columns are consolidated on strip_resp_headers and the
	// surviving handler is the "Feature B" block further down.
	// v2.9.169: add_report_to — set Report-To response header (JSON endpoint group for CSP/NEL reporting).
	if p.AddReportTo != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Report-To": []any{p.AddReportTo},
				},
			},
		})
	}
	// v2.9.170: add_nel_header — set NEL (Network Error Logging) response header.
	if p.AddNELHeader != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Nel": []any{p.AddNELHeader},
				},
			},
		})
	}
	// v2.9.171: block_http_methods — reject listed HTTP methods with 405 Method Not Allowed.
	if p.BlockHTTPMethods != "" {
		for _, method := range strings.Split(p.BlockHTTPMethods, ",") {
			method = strings.TrimSpace(strings.ToUpper(method))
			if method == "" {
				continue
			}
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match": []any{
							map[string]any{"method": []any{method}},
						},
						"handle": []any{
							denyResponse(405, "405 Method Not Allowed", map[string]any{
								"Allow": []any{"GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS"},
							}),
						},
					},
				},
			})
		}
	}
	// v2.9.172: add_service_worker_allowed — set Service-Worker-Allowed response header to expand SW scope.
	if p.AddServiceWorkerAllowed != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Service-Worker-Allowed": []any{p.AddServiceWorkerAllowed},
				},
			},
		})
	}
	// v2.9.173: add_accept_ch — set Accept-CH response header to declare supported client hints.
	if p.AddAcceptCH != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Accept-Ch": []any{p.AddAcceptCH},
				},
			},
		})
	}
	// v2.9.174: add_alt_svc — set Alt-Svc response header to advertise alternative services.
	if p.AddAltSvc != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Alt-Svc": []any{p.AddAltSvc},
				},
			},
		})
	}
	// v2.9.175: add_content_language — set Content-Language response header.
	if p.AddContentLanguage != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Content-Language": []any{p.AddContentLanguage},
				},
			},
		})
	}
	// v2.9.176: add_critical_ch — set Critical-CH response header (marks required client hints).
	if p.AddCriticalCH != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Critical-Ch": []any{p.AddCriticalCH},
				},
			},
		})
	}
	// v2.9.177: add_x_download_options — set X-Download-Options: noopen to prevent IE auto-open.
	if p.AddXDownloadOptions {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Download-Options": []any{"noopen"},
				},
			},
		})
	}
	// v2.9.178: deny_user_agent_regexp — block requests whose User-Agent matches the regexp with 403.
	if validRouteRegexp(p.DenyUserAgentRegexp) {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{
						map[string]any{
							"header_regexp": map[string]any{
								"User-Agent": map[string]any{
									"pattern": p.DenyUserAgentRegexp,
								},
							},
						},
					},
					"handle": []any{
						denyForbidden(),
					},
				},
			},
		})
	}
	// v2.9.217: add_x_environment — set static X-Environment request header on upstream calls.
	if p.AddXEnvironment != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Environment": []any{p.AddXEnvironment},
				},
			},
		})
	}
	// v2.9.218: add_x_trace_id — forward X-Trace-ID request header (Caddy UUID per request) to upstream.
	if p.AddXTraceID {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Trace-Id": []any{"{http.request.uuid}"},
				},
			},
		})
	}
	// v2.9.220: add_x_session_id — forward X-Session-ID request header (Caddy UUID per request) to upstream.
	if p.AddXSessionID {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Session-Id": []any{"{http.request.uuid}"},
				},
			},
		})
	}
	// v2.9.221: add_x_response_trace_id — set X-Response-Trace-ID response header (echoes the trace UUID).
	if p.AddXResponseTraceID {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Response-Trace-Id": []any{"{http.request.uuid}"},
				},
			},
		})
	}
	// v2.9.222: add_x_request_local_addr — forward X-Local-Addr request header (Caddy listen IP) to upstream.
	if p.AddXRequestLocalAddr {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Local-Addr": []any{"{http.request.local.host}"},
				},
			},
		})
	}
	// v2.9.223: add_x_request_local_port — forward X-Local-Port request header (Caddy listen port) to upstream.
	if p.AddXRequestLocalPort {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Local-Port": []any{"{http.request.local.port}"},
				},
			},
		})
	}
	// v2.9.224: add_x_request_path_info — forward X-PathInfo header (CGI-style PATH_INFO) to upstream.
	if p.AddXRequestPathInfo {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Pathinfo": []any{"{http.request.uri.path}"},
				},
			},
		})
	}
	// v2.9.258: force_canonical_host — when set, any request whose Host
	// header doesn't equal the canonical value gets a 301 to the canonical
	// equivalent (path + query preserved). Common SEO pattern: redirect
	// www.example.com → example.com (or vice versa) to avoid duplicate
	// content penalties.
	if p.ForceCanonicalHost != "" {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{
						map[string]any{
							"not": []any{
								map[string]any{"host": []any{p.ForceCanonicalHost}},
							},
						},
					},
					"handle": []any{map[string]any{
						"handler": "static_response",
						"headers": map[string]any{
							"Location": []any{"https://" + p.ForceCanonicalHost + "{http.request.uri}"},
						},
						"status_code": 301,
					}},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.259: add_x_robots_noindex_quick — quick X-Robots-Tag noindex toggle.
	// v2.10.5: delete+set so a stacked upstream / bundle / XRobotsTag-text value
	// doesn't end up alongside ours.
	// v2.45.2: the `delete` was dropped — Caddy applies delete after set, which removed the header entirely; `set` alone replaces any upstream value.
	if p.AddXRobotsNoindexQuick {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Robots-Tag": []any{"noindex, nofollow"},
				},
			},
		})
	}
	// v2.9.260: block_bot_user_agents — built-in regexp matching common
	// scrapers (AhrefsBot, SemrushBot, Bytespider, MJ12bot, DotBot, etc.).
	// 403 on match. Maintained as a single regex string here so users get
	// a baseline blocklist with one click without needing to write their own.
	if p.BlockBotUserAgents {
		const botRegex = `(?i)(AhrefsBot|SemrushBot|Bytespider|MJ12bot|DotBot|PetalBot|DataForSeoBot|YandexBot|BLEXBot|SerpstatBot)`
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"header_regexp": map[string]any{
							"User-Agent": map[string]any{"pattern": botRegex},
						},
					}},
					"handle": []any{denyForbidden()},
				},
			},
		})
	}
	// v2.9.261: block_admin_paths — 404 common admin / config paths so
	// scanners that probe /wp-admin, /.git, /.env, /phpmyadmin etc. on
	// non-applicable upstreams don't waste upstream cycles. 404 (rather
	// than 403) so the scanner doesn't learn the path exists at all.
	if p.BlockAdminPaths {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{"path": []any{
						"/wp-admin*", "/wp-login*", "/.git*", "/.env*",
						"/phpmyadmin*", "/myadmin*", "/.svn*", "/.hg*",
						"/.aws*", "/.ssh*", "/admin/config.php*",
					}}},
					"handle": []any{denyResponse(404, "404 Not Found", nil)},
				},
			},
		})
	}
	// v2.9.262: add_link_dns_prefetch — Link: <…>; rel=dns-prefetch response header.
	if p.AddLinkDNSPrefetch != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"add": map[string]any{
					"Link": []any{p.AddLinkDNSPrefetch + "; rel=dns-prefetch"},
				},
			},
		})
	}
	// v2.9.263: add_link_preconnect — Link: <…>; rel=preconnect response header.
	if p.AddLinkPreconnect != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"add": map[string]any{
					"Link": []any{p.AddLinkPreconnect + "; rel=preconnect"},
				},
			},
		})
	}
	// v2.9.264: add_x_csp_disabled — explicitly clear Content-Security-Policy.
	// Different from "no CSP set" because some upstreams set their own CSP
	// header that you may want to suppress at the edge. Sets the header to
	// empty so it overrides any upstream value.
	if p.AddXCSPDisabled {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"delete": []any{"Content-Security-Policy"},
			},
		})
	}
	// v2.9.265: add_x_request_method_override — honor X-HTTP-Method-Override.
	// When the client sends `X-HTTP-Method-Override: PUT`, Caddy rewrites
	// the request method to PUT before forwarding. Common for clients
	// behind firewalls that only allow GET/POST.
	if p.AddXRequestMethodOverride {
		handlers = append(handlers, map[string]any{
			"handler": "rewrite",
			"method":  "{http.request.header.X-Http-Method-Override}",
		})
	}
	// issue #167: the v2.9.250 strip_request_headers block used to emit a
	// second request-delete handler here. It duplicated strip_req_headers
	// (same semantics, different column), so a host with both columns set got
	// two strip directives while only strip_req_headers survived an export.
	// strip_req_headers is now canonical and emits the single directive in the
	// custom-request-headers block above; legacy values are merged into it by
	// the migration in internal/db.
	// v2.9.251: add_x_forwarded_method — forward HTTP method as X-Forwarded-Method.
	if p.AddXForwardedMethod {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Method": []any{"{http.request.method}"},
				},
			},
		})
	}
	// v2.9.252: add_x_request_original_host — preserve original Host header (pre-rewrite).
	if p.AddXRequestOriginalHost {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Original-Host": []any{"{http.request.host}"},
				},
			},
		})
	}
	// v2.9.253: add_x_request_dnt — forward DNT (Do Not Track) header to upstream.
	if p.AddXRequestDNT {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Dnt": []any{"{http.request.header.DNT}"},
				},
			},
		})
	}
	// v2.9.254: add_x_geo_region — set static X-Geo-Region request header.
	if p.AddXGeoRegion != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Geo-Region": []any{p.AddXGeoRegion},
				},
			},
		})
	}
	// v2.9.255: add_x_request_secure — X-Request-Secure: on/off based on TLS state.
	if p.AddXRequestSecure {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					// Caddy expression: TLS handshake completed → "on", else "off".
					"X-Request-Secure": []any{"{http.request.tls.version}"},
				},
			},
		})
	}
	// v2.9.256: add_x_request_query_count — debug header (presence of query string).
	if p.AddXRequestQueryCount {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Query-Count": []any{"{http.request.uri.query}"},
				},
			},
		})
	}
	// v2.9.257: add_x_request_id_header_response — echo trace UUID to response header.
	if p.AddXRequestIDHeaderResponse {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Request-Id": []any{"{http.request.uuid}"},
				},
			},
		})
	}
	// v2.9.242: add_x_real_ssl_protocol — forward TLS version as X-Real-SSL-Protocol to upstream.
	if p.AddXRealSSLProtocol {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Real-SSL-Protocol": []any{"{http.request.tls.version}"},
				},
			},
		})
	}
	// v2.9.243: add_x_real_ssl_cipher — forward negotiated cipher as X-Real-SSL-Cipher to upstream.
	if p.AddXRealSSLCipher {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Real-SSL-Cipher": []any{"{http.request.tls.cipher_suite}"},
				},
			},
		})
	}
	// v2.9.244: add_x_cache_status — set static X-Cache-Status response header.
	if p.AddXCacheStatus != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Cache-Status": []any{p.AddXCacheStatus},
				},
			},
		})
	}
	// v2.9.245: deny_referer_regexp — return 403 when Referer header matches the regexp.
	if validRouteRegexp(p.DenyRefererRegexp) {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{
						map[string]any{
							"header_regexp": map[string]any{
								"Referer": map[string]any{"pattern": p.DenyRefererRegexp},
							},
						},
					},
					"handle": []any{denyForbidden()},
				},
			},
		})
	}
	// v2.9.246: add_x_request_user_agent — forward UA as X-Request-User-Agent to upstream (debug).
	if p.AddXRequestUserAgent {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-User-Agent": []any{"{http.request.header.User-Agent}"},
				},
			},
		})
	}
	// v2.9.247: add_reporting_endpoints — Reporting-Endpoints response header (RFC 8942).
	if p.AddReportingEndpoints != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Reporting-Endpoints": []any{p.AddReportingEndpoints},
				},
			},
		})
	}
	// v2.9.248: add_x_request_byte_count — forward Content-Length as X-Request-Byte-Count.
	if p.AddXRequestByteCount {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Byte-Count": []any{"{http.request.header.Content-Length}"},
				},
			},
		})
	}
	// v2.9.249: add_x_request_received_at — forward server-side timestamp as X-Request-Received-At.
	if p.AddXRequestReceivedAt {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Received-At": []any{"{time.now}"},
				},
			},
		})
	}
	// v2.9.234: add_x_authenticated_user — set static X-Authenticated-User request header.
	if p.AddXAuthenticatedUser != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Authenticated-User": []any{p.AddXAuthenticatedUser},
				},
			},
		})
	}
	// v2.9.235: block_path_extensions — return 403 for paths ending in any
	// of the listed extensions (e.g. ".php,.git,.cgi"). Each extension is
	// matched as a glob `*<ext>` so the matcher catches every path level.
	if p.BlockPathExtensions != "" {
		var globs []any
		for _, ext := range strings.Split(p.BlockPathExtensions, ",") {
			ext = strings.TrimSpace(ext)
			if ext == "" {
				continue
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			globs = append(globs, "*"+ext)
		}
		if len(globs) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match":  []any{map[string]any{"path": globs}},
						"handle": []any{denyForbidden()},
					},
				},
			})
		}
	}
	// v2.9.236: add_link_modulepreload — Link: <…>; rel=modulepreload response header.
	if p.AddLinkModulePreload != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"add": map[string]any{
					"Link": []any{p.AddLinkModulePreload + "; rel=modulepreload"},
				},
			},
		})
	}
	// v2.9.237: add_x_remote_user — set static X-Remote-User request header (Nginx-style).
	if p.AddXRemoteUser != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Remote-User": []any{p.AddXRemoteUser},
				},
			},
		})
	}
	// v2.9.238: add_x_forwarded_path — forward X-Forwarded-Path request header (URI path) to upstream.
	if p.AddXForwardedPath {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Path": []any{"{http.request.uri.path}"},
				},
			},
		})
	}
	// v2.9.239: add_x_geo_country_code — set static X-Geo-Country header (CDN convention).
	if p.AddXGeoCountryCode != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Geo-Country": []any{p.AddXGeoCountryCode},
				},
			},
		})
	}
	// v2.9.240: add_x_request_priority — RFC 9218 Priority hints in X-Request-Priority response header.
	if p.AddXRequestPriority != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Request-Priority": []any{p.AddXRequestPriority},
				},
			},
		})
	}
	// v2.9.212: add_x_request_remote_port — forward client TCP port as X-Request-Remote-Port to upstream.
	if p.AddXRequestRemotePort {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Remote-Port": []any{"{http.request.remote.port}"},
				},
			},
		})
	}
	// v2.9.213: add_x_request_protocol — forward HTTP version (HTTP/1.1, HTTP/2) as X-Request-Protocol to upstream.
	if p.AddXRequestProtocol {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Protocol": []any{"{http.request.proto}"},
				},
			},
		})
	}
	// v2.9.214: add_save_data_vary — append Save-Data to the Vary response header for client-hint aware caching.
	if p.AddSaveDataVary {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"add": map[string]any{
					"Vary": []any{"Save-Data"},
				},
			},
		})
	}
	// v2.9.200: add_x_no_archive — set X-No-Archive: yes response header to block archive caching.
	if p.AddXNoArchive {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-No-Archive": []any{"yes"},
				},
			},
		})
	}
	// v2.9.201: add_x_request_hostname — forward X-Request-Hostname request header to upstream.
	if p.AddXRequestHostname {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Hostname": []any{"{http.request.host}"}, // T-1090: {http.request.hostname} does not exist
				},
			},
		})
	}
	// v2.9.202: add_x_xss_protection_disabled — set X-XSS-Protection: 0 response header (disable legacy XSS filter).
	// v2.10.5: delete+set so the bundle's "1; mode=block" doesn't end up
	// alongside our "0" when both are enabled.
	// v2.45.2: the `delete` was dropped — Caddy applies delete after set, which removed the header entirely; `set` alone replaces any upstream value.
	if p.AddXXSSProtectionDisabled {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Xss-Protection": []any{"0"},
				},
			},
		})
	}
	// v2.9.197: add_x_request_referer — forward X-Request-Referer request header (echoes Referer) to upstream.
	if p.AddXRequestReferer {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Referer": []any{"{http.request.header.Referer}"},
				},
			},
		})
	}
	// v2.9.198: add_x_request_origin — forward X-Request-Origin request header (echoes Origin) to upstream.
	if p.AddXRequestOrigin {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Origin": []any{"{http.request.header.Origin}"},
				},
			},
		})
	}
	// v2.9.199: add_x_forwarded_uri — forward X-Forwarded-URI request header (full request URI) to upstream.
	if p.AddXForwardedURI {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Uri": []any{"{http.request.uri}"},
				},
			},
		})
	}
	// v2.9.194: add_x_forwarded_email — set static X-Forwarded-Email request header on upstream calls.
	if p.AddXForwardedEmail != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Email": []any{p.AddXForwardedEmail},
				},
			},
		})
	}
	// v2.9.195: add_x_forwarded_roles — set static X-Forwarded-Roles request header on upstream calls.
	if p.AddXForwardedRoles != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Roles": []any{p.AddXForwardedRoles},
				},
			},
		})
	}
	// v2.9.196: block_query_param_regexp — return 403 when the request's raw query string matches the regexp.
	if validRouteRegexp(p.BlockQueryParamRegexp) {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{
						map[string]any{
							// T-0981 review: vars_regexp, not CEL. Caddy expands
							// {placeholders} inside a CEL string literal before
							// parsing it, so a regexp with braces in it made Caddy
							// refuse the whole config. vars_regexp reads the
							// placeholder key and never expands the pattern.
							"vars_regexp": map[string]any{
								"{http.request.uri.query}": map[string]any{"pattern": p.BlockQueryParamRegexp},
							},
						},
					},
					"handle": []any{
						denyForbidden(),
					},
				},
			},
		})
	}
	// v2.9.191: add_x_real_scheme — forward X-Real-Scheme request header (http or https) to upstream.
	if p.AddXRealScheme {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Real-Scheme": []any{"{http.request.scheme}"},
				},
			},
		})
	}
	// v2.9.192: add_origin_agent_cluster — set Origin-Agent-Cluster: ?1 response header.
	if p.AddOriginAgentCluster {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Origin-Agent-Cluster": []any{"?1"},
				},
			},
		})
	}
	// v2.9.193: add_x_forwarded_groups — set static X-Forwarded-Groups request header on upstream calls.
	if p.AddXForwardedGroups != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Groups": []any{p.AddXForwardedGroups},
				},
			},
		})
	}
	// v2.9.188: add_x_request_method — forward X-Request-Method request header (echoes HTTP method) to upstream.
	if p.AddXRequestMethod {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Method": []any{"{http.request.method}"},
				},
			},
		})
	}
	// v2.9.189: add_x_request_query — forward X-Request-Query request header (echoes query string) to upstream.
	if p.AddXRequestQuery {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Query": []any{"{http.request.uri.query}"},
				},
			},
		})
	}
	// v2.9.190: add_x_forwarded_user — set static X-Forwarded-User request header on upstream calls.
	if p.AddXForwardedUser != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-User": []any{p.AddXForwardedUser},
				},
			},
		})
	}
	// v2.9.185: add_age_zero — set Age: 0 response header to signal a fresh response (CDN bypass).
	if p.AddAgeZero {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Age": []any{"0"},
				},
			},
		})
	}
	// v2.9.186: add_surrogate_control — set Surrogate-Control response header (CDN-only cache directive).
	if p.AddSurrogateControl != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Surrogate-Control": []any{p.AddSurrogateControl},
				},
			},
		})
	}
	// v2.9.187: add_warning_header — set Warning response header (RFC 7234 warning codes).
	if p.AddWarningHeader != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Warning": []any{p.AddWarningHeader},
				},
			},
		})
	}
	// v2.9.182: add_x_clacks_overhead — set X-Clacks-Overhead response header (custom value).
	if p.AddXClacksOverhead != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Clacks-Overhead": []any{p.AddXClacksOverhead},
				},
			},
		})
	}
	// v2.9.183: add_x_ua_compatible — set X-UA-Compatible response header (legacy IE rendering).
	if p.AddXUACompatible != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Ua-Compatible": []any{p.AddXUACompatible},
				},
			},
		})
	}
	// v2.9.179: add_pragma_no_cache — set Pragma: no-cache response header (HTTP/1.0 cache directive).
	if p.AddPragmaNoCache {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Pragma": []any{"no-cache"},
				},
			},
		})
	}
	// v2.9.181: add_x_request_path — inject X-Request-Path request header on upstream calls.
	if p.AddXRequestPath {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Path": []any{"{http.request.uri.path}"},
				},
			},
		})
	}
	// v2.9.156: add_document_policy — set Document-Policy response header for web platform feature controls.
	if p.AddDocumentPolicy != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Document-Policy": []any{p.AddDocumentPolicy},
				},
			},
		})
	}
	// v2.9.154: add_x_powered_by — set a custom X-Powered-By response header.
	if p.AddXPoweredBy != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Powered-By": []any{p.AddXPoweredBy},
				},
			},
		})
	}
	// v2.9.131: strip_x_powered_by — delete X-Powered-By response header (hides technology stack).
	if p.StripXPoweredBy {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"delete": []any{"X-Powered-By"},
			},
		})
	}
	// v2.9.103: add_resp_cookies — append Set-Cookie headers to every response.
	if p.AddRespCookies != "" {
		cookies := []any{}
		for _, line := range strings.Split(p.AddRespCookies, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				cookies = append(cookies, line)
			}
		}
		if len(cookies) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"response": map[string]any{
					"add": map[string]any{
						"Set-Cookie": cookies,
					},
				},
			})
		}
	}
	// v2.9.80: server_header_value — override (or suppress) the Server response header.
	if p.ServerHeaderValue != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Server": []any{p.ServerHeaderValue},
				},
			},
		})
	}
	// v2.9.81: x_robots_tag — X-Robots-Tag response header for search-engine control.
	// v2.10.5: delete+set so this overrides any upstream value cleanly.
	// v2.45.2: the `delete` was dropped — Caddy applies delete after set, which removed the header entirely; `set` alone replaces any upstream value.
	if p.XRobotsTag != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Robots-Tag": []any{p.XRobotsTag},
				},
			},
		})
	}
	// v2.9.82: add_forwarded_header — inject RFC 7239 Forwarded header on upstream requests.
	if p.AddForwardedHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"Forwarded": []any{"for={http.request.remote.host};proto={http.request.scheme};host={http.request.host}"},
				},
			},
		})
	}
	// v2.9.76: add_canonical_link_header — inject Link: <https://primary/>; rel="canonical".
	if p.AddCanonicalLinkHeader && len(domains) > 0 {
		canonical := fmt.Sprintf("<https://%s/>; rel=\"canonical\"", domains[0])
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Link": []any{canonical},
				},
			},
		})
	}
	// v2.9.3: CORS headers — preflight (OPTIONS) handling + response headers.
	// v2.9.8: extended with cors_allow_credentials and cors_expose_headers.
	// v2.9.19: cors_max_age_sec, cors_allow_methods, cors_allow_headers overrides.
	if p.CORSEnabled {
		origins := strings.TrimSpace(p.CORSOrigins)
		if origins == "" {
			origins = "*"
		}
		corsAllowMethods := "GET, POST, PUT, DELETE, PATCH, OPTIONS"
		if p.CORSAllowMethods != "" {
			corsAllowMethods = p.CORSAllowMethods
		}
		corsAllowHeaders := "Content-Type, Authorization, X-Requested-With"
		if p.CORSAllowHeaders != "" {
			corsAllowHeaders = p.CORSAllowHeaders
		}
		corsMaxAge := "86400"
		if p.CORSMaxAgeSec > 0 {
			corsMaxAge = fmt.Sprintf("%d", p.CORSMaxAgeSec)
		}
		preflightHdrs := map[string]any{
			"Access-Control-Allow-Origin":  []any{origins},
			"Access-Control-Allow-Methods": []any{corsAllowMethods},
			"Access-Control-Allow-Headers": []any{corsAllowHeaders},
			"Access-Control-Max-Age":       []any{corsMaxAge},
		}
		respHdrs := map[string]any{
			"Access-Control-Allow-Origin":  []any{origins},
			"Access-Control-Allow-Methods": []any{corsAllowMethods},
			"Access-Control-Allow-Headers": []any{corsAllowHeaders},
		}
		if p.CORSAllowCredentials {
			preflightHdrs["Access-Control-Allow-Credentials"] = []any{"true"}
			respHdrs["Access-Control-Allow-Credentials"] = []any{"true"}
		}
		if p.CORSExposeHeaders != "" {
			respHdrs["Access-Control-Expose-Headers"] = []any{p.CORSExposeHeaders}
		}
		// v2.9.66: cors_allow_private_network — Chrome Private Network Access CORS extension.
		if p.CORSAllowPrivateNetwork {
			preflightHdrs["Access-Control-Allow-Private-Network"] = []any{"true"}
		}
		// Handle OPTIONS preflight: respond immediately with 204.
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{"method": []any{"OPTIONS"}}},
					"handle": []any{
						map[string]any{
							"handler":  "headers",
							"response": map[string]any{"set": preflightHdrs},
						},
						map[string]any{"handler": "static_response", "status_code": 204},
					},
					"terminal": true,
				},
			},
		})
		// For non-OPTIONS requests: add CORS headers to the response.
		handlers = append(handlers, map[string]any{
			"handler":  "headers",
			"response": map[string]any{"set": respHdrs},
		})
	}
	// v2.9.152: add_cors_vary_header — add Vary: Origin for correct CDN caching of CORS responses.
	if p.AddCORSVaryHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"add": map[string]any{
					"Vary": []any{"Origin"},
				},
			},
		})
	}
	// v2.9.2: URL rewrite rules — each rule becomes a Caddy `rewrite` handler.
	// strip_prefix: chop a leading path segment via regexp.
	// add_prefix: prepend a path prefix via static_response placeholder.
	// regex: apply a regexp substitution to the path.
	for _, rule := range p.URLRewriteList() {
		from := strings.TrimSpace(rule.From)
		to := strings.TrimSpace(rule.To)
		if from == "" {
			continue
		}
		switch rule.Type {
		case "strip_prefix":
			// Rewrite /prefix/rest → /rest
			handlers = append(handlers, map[string]any{
				"handler":           "rewrite",
				"strip_path_prefix": from,
			})
		case "add_prefix":
			// Rewrite /path → /prefix/path
			handlers = append(handlers, map[string]any{
				"handler": "rewrite",
				"uri":     from + "{http.request.uri}",
			})
		case "regex":
			if to == "" {
				to = "/"
			}
			// T-0981 review: rewrite.uri is a string, so the {path:{find,
			// replace}} object made Caddy refuse the whole config for any
			// Regex rule since v2.9.202. Caddy's field for this is
			// path_regexp. A pattern that doesn't compile is left out.
			if !validRouteRegexp(from) {
				continue
			}
			handlers = append(handlers, map[string]any{
				"handler":     "rewrite",
				"path_regexp": []any{map[string]any{"find": from, "replace": to}},
			})
		}
	}
	// v2.9.67: robots_txt_disallow_all — serve "User-agent: *\nDisallow: /" for all bots.
	if p.RobotsTxtDisallowAll {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"path":   []any{"/robots.txt"},
						"method": []any{"GET", "HEAD"},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 200,
						"headers":     map[string]any{"Content-Type": []any{"text/plain; charset=utf-8"}},
						"body":        "User-agent: *\nDisallow: /",
					}},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.5: custom robots.txt — intercept GET/HEAD /robots.txt and serve
	// the configured body before the request reaches the upstream.
	if p.RobotsTxt != "" {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"path":   []any{"/robots.txt"},
						"method": []any{"GET", "HEAD"},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 200,
						"headers":     map[string]any{"Content-Type": []any{"text/plain; charset=utf-8"}},
						"body":        p.RobotsTxt,
					}},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.79: security_txt_body — serve custom security.txt at /.well-known/security.txt.
	if p.SecurityTxtBody != "" {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"path":   []any{"/.well-known/security.txt"},
						"method": []any{"GET", "HEAD"},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 200,
						"headers":     map[string]any{"Content-Type": []any{"text/plain; charset=utf-8"}},
						"body":        p.SecurityTxtBody,
					}},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.92: http2_push_paths — push static resources via HTTP/2 server push.
	if p.HTTP2PushPaths != "" {
		var resources []any
		for _, path := range strings.Split(p.HTTP2PushPaths, "\n") {
			path = strings.TrimSpace(path)
			if path != "" && !strings.HasPrefix(path, "#") {
				resources = append(resources, map[string]any{"target": path}) // T-0980: push resources use target
			}
		}
		if len(resources) > 0 {
			handlers = append(handlers, map[string]any{
				"handler":   "push",
				"resources": resources,
			})
		}
	}
	// v2.9.93: deny_content_types — reject requests whose Content-Type matches a blocked prefix (415).
	if p.DenyContentTypes != "" {
		var typePatterns []any
		for _, ct := range strings.Split(p.DenyContentTypes, ",") {
			ct = strings.TrimSpace(ct)
			if ct != "" {
				typePatterns = append(typePatterns, ct+"*")
			}
		}
		if len(typePatterns) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match": []any{map[string]any{
							"header": map[string]any{
								"Content-Type": typePatterns,
							},
						}},
						"handle": []any{map[string]any{
							"handler":     "static_response",
							"status_code": 415,
							"body":        "Unsupported Media Type.\n",
						}},
						"terminal": true,
					},
				},
			})
		}
	}
	// v2.9.3: request body size limit (Caddy request_body handler).
	// v2.9.29: also sets read_timeout when RequestBodyReadTimeoutSec > 0.
	// T-0980: request_body has no read_timeout in Caddy v2.11 (it made Caddy
	// refuse the config), so RequestBodyReadTimeoutSec has no effect.
	if p.MaxRequestBodyMB > 0 {
		handlers = append(handlers, map[string]any{
			"handler":  "request_body",
			"max_size": int64(p.MaxRequestBodyMB) * 1024 * 1024,
		})
	}
	// v2.9.3: maintenance mode — serve 503 with a simple HTML body instead
	// of forwarding to the upstream. Also honoured during a scheduled window.
	if p.MaintenanceMode || p.InScheduledMaintenanceWindow() {
		maintenanceBody := `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Maintenance</title><style>*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.card{background:#fff;border-radius:16px;padding:40px 48px;text-align:center;box-shadow:0 4px 32px rgba(0,0,0,.08);max-width:480px}h1{font-size:1.5rem;color:#1e293b;margin:16px 0 8px}p{color:#64748b;font-size:.95rem;line-height:1.6;margin:0}</style></head><body><div class="card"><svg width="48" height="48" fill="none" stroke="#f59e0b" stroke-width="1.5" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M10.34 15.84c-.688-.06-1.386-.09-2.09-.09H7.5a4.5 4.5 0 010-9h.75c.704 0 1.402-.03 2.09-.09m0 9.18c.253.962.584 1.892.985 2.783.247.55.06 1.21-.463 1.511l-.657.38c-.551.318-1.26.117-1.527-.461a20.845 20.845 0 01-1.44-4.282m3.102.069a18.03 18.03 0 01-.59-4.59c0-1.586.205-3.124.59-4.59m0 9.18a23.848 23.848 0 018.835 2.535M10.34 6.66a23.847 23.847 0 008.835-2.535m0 0A23.74 23.74 0 0018.795 3m.38 1.125a23.91 23.91 0 011.014 5.395m-1.014 8.855c-.118.38-.245.754-.38 1.125m.38-1.125a23.91 23.91 0 001.014-5.395m0-3.46c.495.413.811 1.035.811 1.73 0 .695-.316 1.317-.811 1.73m0-3.46a24.347 24.347 0 010 3.46"/></svg><h1>Down for Maintenance</h1><p>` + htmlEscape(msgOrDefault(p.MaintenanceMsg, "We're making improvements and will be back shortly. Thank you for your patience.")) + `</p></div></body></html>`
		maintHeaders := map[string]any{
			"Content-Type": []any{"text/html; charset=utf-8"},
			"Retry-After": []any{func() string {
				if p.MaintenanceRetryAfterSec > 0 {
					return strconv.Itoa(p.MaintenanceRetryAfterSec)
				}
				return "3600"
			}()},
		}
		// v2.9.100: maintenance_custom_headers — extra "Name: Value" headers on the 503 response.
		if p.MaintenanceCustomHeaders != "" {
			for _, line := range strings.Split(p.MaintenanceCustomHeaders, "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if idx := strings.IndexByte(line, ':'); idx > 0 {
					name := strings.TrimSpace(line[:idx])
					val := strings.TrimSpace(line[idx+1:])
					if name != "" {
						maintHeaders[name] = []any{val}
					}
				}
			}
		}
		var maintHandler map[string]any
		// v2.9.157: maintenance_redirect_url — redirect to external page instead of inline 503.
		if p.MaintenanceRedirectURL != "" {
			maintHandler = map[string]any{
				"handler":     "static_response",
				"status_code": 302,
				"headers": map[string]any{
					"Location": []any{p.MaintenanceRedirectURL},
				},
			}
		} else {
			maintHandler = map[string]any{
				"handler":     "static_response",
				"status_code": maintenanceStatusCode(p.MaintenanceStatusCode),
				"headers":     maintHeaders,
				"body":        maintenanceBody,
			}
		}
		// v2.9.118: maintenance_allowed_ips — IPs/CIDRs that bypass maintenance and reach the upstream.
		if p.MaintenanceAllowedIPs != "" {
			// T-1010: entries Caddy cannot parse are left out; with none
			// left, maintenance applies to everyone (fails closed).
			var allowedRanges []any
			ok, _ := clientIPRanges(p.MaintenanceAllowedIPs)
			for _, cidr := range ok {
				allowedRanges = append(allowedRanges, cidr)
			}
			if len(allowedRanges) > 0 {
				handlers = append(handlers, map[string]any{
					"handler": "subroute",
					"routes": []any{map[string]any{
						"match": []any{map[string]any{
							"not": []any{map[string]any{
								"client_ip": map[string]any{"ranges": allowedRanges},
							}},
						}},
						"handle":   []any{maintHandler},
						"terminal": true,
					}},
				})
			} else {
				handlers = append(handlers, maintHandler)
			}
		} else {
			handlers = append(handlers, maintHandler)
		}
		// Still append advancedHandlers so custom error_pages/rate_limit work,
		// but skip the reverse_proxy by returning early from handler chain.
		// (Caddy will short-circuit after static_response.)
	}
	// Feature A: Inject X-Request-Id (or custom header) for distributed tracing.
	if p.AddRequestID {
		ridHeader := p.RequestIDHeaderName
		if ridHeader == "" {
			ridHeader = "X-Request-Id"
		}
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					ridHeader: []any{"{http.request.uuid}"},
				},
			},
		})
		// v2.9.147: add_request_id_to_response — echo the request trace ID in the response header.
		if p.AddRequestIDToResponse {
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"response": map[string]any{
					"set": map[string]any{
						ridHeader: []any{"{http.request.header." + ridHeader + "}"},
					},
				},
			})
		}
	}
	// v2.9.102: inject_request_timestamp — add X-Request-Timestamp header with the UNIX epoch.
	if p.InjectRequestTimestamp {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Timestamp": []any{"{time.now.unix}"},
				},
			},
		})
	}
	// v2.9.140: add_x_request_start — inject X-Request-Start with millisecond epoch for APM tools.
	if p.AddXRequestStart {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Request-Start": []any{"t={time.now.unix_ms}"},
				},
			},
		})
	}
	// v2.9.104: strip_accept_encoding — delete Accept-Encoding before forwarding to prevent upstream compression.
	if p.StripAcceptEncoding {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"delete": []any{"Accept-Encoding"},
			},
		})
	}
	// v2.9.129: force_upstream_encoding — override Accept-Encoding sent to upstream (e.g. "gzip","identity","br").
	if p.ForceUpstreamEncoding != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"Accept-Encoding": []any{p.ForceUpstreamEncoding},
				},
			},
		})
	}
	// v2.9.109: strip_authorization_header — delete Authorization before forwarding (for proxy-level auth replacement).
	if p.StripAuthorizationHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"delete": []any{"Authorization"},
			},
		})
	}
	// v2.9.110: real_ip_from_header — copy real client IP from a custom header into X-Real-IP.
	if p.RealIPFromHeader != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Real-IP": []any{"{http.request.header." + p.RealIPFromHeader + "}"},
				},
			},
		})
	}
	// v2.9.112: add_x_forwarded_port — add X-Forwarded-Port with the incoming request port.
	if p.AddXForwardedPort {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Port": []any{"{http.request.port}"},
				},
			},
		})
	}
	// v2.9.117: add_x_forwarded_host — inject X-Forwarded-Host with the original Host value.
	if p.AddXForwardedHost {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Host": []any{"{http.request.host}"},
				},
			},
		})
	}
	// v2.9.143: add_x_forwarded_scheme — inject X-Forwarded-Scheme with the client-facing scheme.
	if p.AddXForwardedScheme {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Forwarded-Scheme": []any{"{http.request.scheme}"},
				},
			},
		})
	}
	// v2.9.159: add_origin_header — inject Origin request header for upstream APIs that require it.
	if p.AddOriginHeader != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"Origin": []any{p.AddOriginHeader},
				},
			},
		})
	}
	// v2.9.149: add_x_real_ip — inject X-Real-IP with the direct client IP.
	if p.AddXRealIP {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"set": map[string]any{
					"X-Real-IP": []any{"{http.request.remote.host}"},
				},
			},
		})
	}
	// v2.9.150: strip_incoming_x_forwarded_for — delete X-Forwarded-For to prevent IP spoofing.
	if p.StripIncomingXForwardedFor {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"delete": []any{"X-Forwarded-For"},
			},
		})
	}
	// Feature B: Strip configured response headers from upstream replies.
	if toStrip := p.StripRespHeaderList(); len(toStrip) > 0 {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"delete": toStrip,
			},
		})
	}
	// Feature C: Block requests from listed user-agent patterns (case-insensitive regex OR).
	if p.BlockedAgents != "" {
		var patterns []string
		for _, a := range strings.Split(p.BlockedAgents, ",") {
			a = strings.TrimSpace(a)
			if a != "" {
				patterns = append(patterns, regexp.QuoteMeta(a))
			}
		}
		if len(patterns) > 0 {
			combined := strings.Join(patterns, "|")
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match": []any{map[string]any{
							"header_regexp": map[string]any{
								"User-Agent": map[string]any{"pattern": "(?i)(" + combined + ")"}, // T-0980: header_regexp takes {pattern}
							},
						}},
						"handle":   []any{denyResponse(403, "Access denied.", nil)},
						"terminal": true,
					},
				},
			})
		}
	}
	// v2.9.78: block_ua_regexp — block requests whose User-Agent matches the Go regexp (403).
	if validRouteRegexp(p.BlockUARegexp) {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"header_regexp": map[string]any{
							"User-Agent": map[string]any{"pattern": p.BlockUARegexp}, // T-0980: header_regexp takes {pattern}
						},
					}},
					"handle":   []any{denyResponse(403, "Access denied.", nil)},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.107: block_referer_regexp — block requests whose Referer header matches the Go regexp (hotlink protection).
	if validRouteRegexp(p.BlockRefererRegexp) {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"header_regexp": map[string]any{
							"Referer": map[string]any{"pattern": p.BlockRefererRegexp}, // T-0980: header_regexp takes {pattern}
						},
					}},
					"handle":   []any{denyResponse(403, "Access denied.", nil)},
					"terminal": true,
				},
			},
		})
	}
	// v2.9.137: deny_request_content_type — block requests whose Content-Type matches a configured MIME type.
	if p.DenyRequestContentType != "" {
		var typePatterns []string
		for _, ct := range strings.Split(p.DenyRequestContentType, ",") {
			ct = strings.TrimSpace(ct)
			if ct != "" {
				typePatterns = append(typePatterns, regexp.QuoteMeta(ct))
			}
		}
		if len(typePatterns) > 0 {
			combined := "(?i)(" + strings.Join(typePatterns, "|") + ")"
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{map[string]any{
					"match": []any{map[string]any{
						"header_regexp": map[string]any{"Content-Type": map[string]any{"pattern": combined}},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 415,
						"body":        "Unsupported Media Type\n",
					}},
					"terminal": true,
				}},
			})
		}
	}
	// v2.9.121: deny_referer_empty — block requests that carry no Referer header (prevents direct hotlinking).
	if p.DenyRefererEmpty {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{map[string]any{
				"match": []any{map[string]any{
					"not": []any{map[string]any{
						"header": map[string]any{"Referer": []any{"*"}},
					}},
				}},
				"handle":   []any{denyResponse(403, "Access denied.", nil)},
				"terminal": true,
			}},
		})
	}
	// v2.9.108: add_content_type_nosniff — add X-Content-Type-Options: nosniff response header.
	// v2.10.5: delete+set so this doesn't stack alongside the bundle's nosniff
	// when both `security_headers_enabled` and this individual toggle are on.
	// v2.45.2: the `delete` was dropped — Caddy applies delete after set, which removed the header entirely; `set` alone replaces any upstream value.
	if p.AddContentTypeNosniff {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"X-Content-Type-Options": []any{"nosniff"},
				},
			},
		})
	}
	// Inject or override Cache-Control response header.
	if p.ResponseCacheControl != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Cache-Control": []any{p.ResponseCacheControl},
				},
			},
		})
	}
	// v2.9.128: add_expect_ct_header — add Expect-CT: enforce response header for certificate transparency.
	if p.AddExpectCTHeader {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Expect-CT": []any{"enforce"},
				},
			},
		})
	}
	// v2.9.139: add_cache_control_public — add Cache-Control: public response header for CDN caching.
	if p.AddCacheControlPublic {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Cache-Control": []any{"public"},
				},
			},
		})
	}
	// v2.9.120: add_cache_control_no_store — force Cache-Control: no-store on all responses.
	if p.AddCacheControlNoStore {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Cache-Control": []any{"no-store"},
				},
			},
		})
	}
	// v2.9.144: response_cache_ttl_sec — set Cache-Control: max-age=N on responses.
	if p.ResponseCacheTTLSec > 0 {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Cache-Control": []any{fmt.Sprintf("max-age=%d", p.ResponseCacheTTLSec)},
				},
			},
		})
	}
	// v2.9.145: add_link_preload — set Link response header for HTTP/2 preload hints.
	if p.AddLinkPreload != "" {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Link": []any{p.AddLinkPreload},
				},
			},
		})
	}
	// v2.9.11: error_redirect_url takes priority over error_page_html — redirect
	// the client to a custom URL instead of serving the error inline.
	if p.ErrorRedirectURL != "" {
		reverseProxy["handle_response"] = []any{
			map[string]any{
				"match": map[string]any{"status_code": []any{4, 5}},
				// T-0980: handle_response takes routes, not handle.
				"routes": []any{map[string]any{"handle": []any{
					map[string]any{
						"handler":     "static_response",
						"status_code": 302,
						"headers":     map[string]any{"Location": []any{p.ErrorRedirectURL}},
					},
				}}},
			},
		}
	} else if p.ErrorPageHTML != "" {
		// v2.9.58: error_page_codes — if set, only intercept these specific codes.
		var epMatch map[string]any
		if p.ErrorPageCodes != "" {
			var codes []any
			for _, cs := range strings.Split(p.ErrorPageCodes, ",") {
				cs = strings.TrimSpace(cs)
				if code, err := strconv.Atoi(cs); err == nil && code >= 100 && code <= 599 {
					codes = append(codes, code)
				}
			}
			if len(codes) > 0 {
				epMatch = map[string]any{"status_code": codes}
			}
		}
		if epMatch == nil {
			epMatch = map[string]any{"status_code": []any{4, 5}}
		}
		reverseProxy["handle_response"] = []any{
			map[string]any{
				"match": epMatch,
				"routes": []any{map[string]any{"handle": []any{
					map[string]any{
						"handler":     "static_response",
						"status_code": "{http.reverse_proxy.status_code}",
						"headers":     map[string]any{"Content-Type": []any{"text/html; charset=utf-8"}},
						"body":        p.ErrorPageHTML,
					},
				}}},
			},
		}
	}
	handlers = append(handlers, advancedHandlers...)

	// v2.9.28: query string control — strip or selectively delete query params before forwarding.
	if p.StripQueryString {
		// Drop the entire query string by rewriting the URI to the path only.
		handlers = append(handlers, map[string]any{
			"handler": "rewrite",
			"uri":     "{http.request.uri.path}",
		})
	} else if p.DeleteQueryParams != "" {
		// Delete specific query parameters (e.g. tracking IDs) while keeping the rest.
		var delParams []any
		for _, q := range strings.Split(p.DeleteQueryParams, ",") {
			q = strings.TrimSpace(q)
			if q != "" {
				delParams = append(delParams, q)
			}
		}
		if len(delParams) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "rewrite",
				"query": map[string]any{
					"delete": delParams,
				},
			})
		}
	}

	// v2.9.27: forward_auth — delegate authentication to an external service.
	// If the auth service returns non-2xx the response is sent to the client
	// directly (typically 401/403). On 2xx, configured headers are copied to
	// the upstream request and the proxy continues normally.
	if p.ForwardAuthURL != "" {
		faHandler := buildForwardAuthHandler(p)
		// v2.9.184: forward_auth_skip_paths — wrap forward_auth in a subroute that skips
		// listed path prefixes, so health/metrics/etc. bypass the auth subrequest.
		if p.ForwardAuthSkipPaths != "" {
			var skipPaths []any
			for _, sp := range strings.Split(p.ForwardAuthSkipPaths, ",") {
				sp = strings.TrimSpace(sp)
				if sp == "" {
					continue
				}
				if !strings.HasSuffix(sp, "*") {
					sp = sp + "*"
				}
				skipPaths = append(skipPaths, sp)
			}
			if len(skipPaths) > 0 {
				handlers = append(handlers, map[string]any{
					"handler": "subroute",
					"routes": []any{
						map[string]any{
							"match": []any{
								map[string]any{
									"not": []any{
										map[string]any{"path": skipPaths},
									},
								},
							},
							"handle": []any{faHandler},
						},
					},
				})
			} else {
				handlers = append(handlers, faHandler)
			}
		} else {
			handlers = append(handlers, faHandler)
		}
	}

	// v2.9.53: grpc_web_enabled — transcode gRPC-Web requests to standard gRPC for the upstream.
	// Must be placed immediately before the reverse_proxy handler so it intercepts gRPC-Web
	// Content-Type frames before the proxy forwards them.
	// T-0980: no grpc_web handler module ships in Caddy or the caddyui-caddy
	// image, so this made Caddy refuse the whole server config. No effect.
	_ = p.GRPCWebEnabled

	// v2.9.16: strip path prefix before forwarding to upstream.
	if p.StripPathPrefix && p.PathMatcher != "" {
		prefix := strings.TrimRight(p.PathMatcher, "/*")
		if prefix != "" {
			handlers = append(handlers, map[string]any{
				"handler":           "rewrite",
				"strip_path_prefix": prefix,
			})
		}
	}
	// v2.9.36: upstream_path_prefix — prepend a static prefix to every upstream
	// request URI (e.g. public / → upstream /v2/). Applied after path-prefix
	// stripping so both options can be combined.
	if p.UpstreamPathPrefix != "" {
		pfx := "/" + strings.TrimLeft(p.UpstreamPathPrefix, "/")
		handlers = append(handlers, map[string]any{
			"handler": "rewrite",
			"uri":     pfx + "{http.request.uri}",
		})
	}
	// v2.9.56: strip_path_suffix — remove a static suffix from the request path before proxying.
	if p.StripPathSuffix != "" {
		handlers = append(handlers, map[string]any{
			"handler":           "rewrite",
			"strip_path_suffix": p.StripPathSuffix,
		})
	}
	// v2.9.57: add_req_query_params — append key=value pairs to the upstream query string.
	if p.AddReqQueryParams != "" {
		addQuery := map[string][]string{}
		for _, pair := range strings.FieldsFunc(p.AddReqQueryParams, func(r rune) bool {
			return r == ',' || r == '\n'
		}) {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			parts := strings.SplitN(pair, "=", 2)
			key := strings.TrimSpace(parts[0])
			val := ""
			if len(parts) == 2 {
				val = strings.TrimSpace(parts[1])
			}
			if key != "" {
				addQuery[key] = append(addQuery[key], val)
			}
		}
		if len(addQuery) > 0 {
			// T-0980: rewrite query.add is a list of {key,val}, not a map.
			keys := make([]string, 0, len(addQuery))
			for k := range addQuery {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			qAny := []any{}
			for _, k := range keys {
				for _, v := range addQuery[k] {
					qAny = append(qAny, map[string]any{"key": k, "val": v})
				}
			}
			handlers = append(handlers, map[string]any{
				"handler": "rewrite",
				"query":   map[string]any{"add": qAny},
			})
		}
	}
	// v2.9.267: additional_upstream_rules — path-based upstream overrides
	// emitted as terminal subroutes BEFORE the main reverse_proxy. Each
	// rule gets its own match{path}+handle{reverse_proxy}; unmatched paths
	// fall through to the host's main forward_*. Common pattern: Nextcloud
	// + notify_push + AppAPI on a single hostname (each on a different
	// internal upstream). StripPrefix mirrors `handle_path` (rewrites the
	// URI to drop the matched prefix); when off the full path is forwarded.
	if rules := p.UpstreamRuleList(); len(rules) > 0 {
		for _, rule := range rules {
			if rule.Path == "" || rule.Host == "" || rule.Port == 0 {
				continue
			}
			scheme := strings.ToLower(strings.TrimSpace(rule.Scheme))
			if scheme != "https" {
				scheme = "http"
			}
			// Build a minimal reverse_proxy with TLS handling matching the
			// host-wide options for self-signed upstreams (most common in
			// Docker-internal multi-upstream setups).
			rp := map[string]any{
				"handler": "reverse_proxy",
				"upstreams": []any{
					map[string]any{"dial": fmt.Sprintf("%s:%d", rule.Host, rule.Port)},
				},
			}
			if scheme == "https" {
				rp["transport"] = map[string]any{
					"protocol": "http",
					"tls": map[string]any{
						"insecure_skip_verify": !p.SSLVerifyUpstream,
					},
				}
			}
			subHandlers := []any{}
			// v2.9.267: per-rule X-Real-IP toggle (independent of host-wide).
			if rule.AddXRealIP {
				subHandlers = append(subHandlers, map[string]any{
					"handler": "headers",
					"request": map[string]any{
						"set": map[string]any{
							"X-Real-Ip": []any{"{http.request.remote.host}"},
						},
					},
				})
			}
			// v2.9.267: handle_path equivalent — rewrite the URI to drop
			// the matched prefix before forwarding. The strip path is the
			// rule's path with any trailing wildcard removed.
			if rule.StripPrefix {
				stripPfx := strings.TrimRight(rule.Path, "*")
				stripPfx = strings.TrimRight(stripPfx, "/")
				if stripPfx != "" {
					subHandlers = append(subHandlers, map[string]any{
						"handler":           "rewrite",
						"strip_path_prefix": stripPfx,
					})
				}
			}
			subHandlers = append(subHandlers, rp)
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match":    []any{map[string]any{"path": []any{rule.Path}}},
						"handle":   subHandlers,
						"terminal": true,
					},
				},
			})
		}
	}
	// v2.9.266: proxy_redirect_rules — when present, emit a subroute BEFORE
	// the reverse_proxy that catches matching paths and redirects. The
	// reverse_proxy still handles every path that doesn't match any rule
	// (Caddy falls through after the subroute completes for unmatched
	// paths). Each rule: {path, code, destination}. Empty destination +
	// non-2xx code = static response with no Location header (e.g. 410
	// Gone for retired endpoints).
	if rules := p.ProxyRedirectRuleList(); len(rules) > 0 {
		ruleRoutes := []any{}
		for _, rule := range rules {
			if rule.Path == "" {
				continue
			}
			code := rule.Code
			if code == 0 {
				code = 301
			}
			var ruleHandle map[string]any
			if rule.Destination == "" {
				ruleHandle = map[string]any{
					"handler":     "static_response",
					"status_code": code,
				}
			} else {
				ruleHandle = map[string]any{
					"handler": "static_response",
					"headers": map[string]any{
						"Location": []any{rule.Destination},
					},
					"status_code": code,
				}
			}
			ruleRoutes = append(ruleRoutes, map[string]any{
				"match":    []any{map[string]any{"path": []any{rule.Path}}},
				"handle":   []any{ruleHandle},
				"terminal": true,
			})
		}
		if len(ruleRoutes) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes":  ruleRoutes,
			})
		}
	}

	// Issue #110: per-host HTTP Basic Auth. BasicAuthEnabled and its bcrypt
	// accounts were persisted and shown in the form, but the live route JSON
	// never emitted Caddy's authentication/http_basic handler — so no login was
	// ever enforced and requests passed straight through. Emit it here, as the
	// last gate before the reverse_proxy, so a request that reaches the upstream
	// has already been authenticated.
	if p.BasicAuthEnabled {
		if accounts := basicAuthAccounts(p.BasicAuthUserList()); len(accounts) > 0 {
			realm := strings.TrimSpace(p.BasicAuthRealm)
			if realm == "" {
				realm = "Restricted"
			}
			handlers = append(handlers, map[string]any{
				"handler": "authentication",
				"providers": map[string]any{
					"http_basic": map[string]any{
						"hash":     map[string]any{"algorithm": "bcrypt"},
						"accounts": accounts,
						"realm":    realm,
					},
				},
			})
		}
	}

	// Issue #304: Souin HTTP cache from the host's middleware profile, last
	// before the upstream — after the WAF (first in the chain), forward auth,
	// IP restrictions and rewrites, so a cached response is only ever served
	// to a request that already passed every check. The subroute matcher keeps credentialed and non-GET/HEAD
	// requests out of the cache entirely (see BuildCacheSubroute).
	if p.Cache != nil && p.Cache.TTLSeconds > 0 {
		handlers = append(handlers, BuildCacheSubroute(p.Cache, p.ID))
	}
	handlers = append(handlers, reverseProxy)

	// v2.9.16: path-based routing — narrow the match to a specific path prefix.
	// v2.9.65: path_matcher_type controls how PathMatcher is applied.
	matchObj := map[string]any{"host": asIfaceStrings(domains)}
	if p.PathMatcher != "" {
		switch p.PathMatcherType {
		case "exact":
			// Exact path match — only match this literal path (no wildcard).
			matchObj["path"] = []any{p.PathMatcher}
		case "regexp":
			// Regular expression match against the path.
			matchObj["path_regexp"] = map[string]any{"pattern": p.PathMatcher}
		default:
			// '' or "prefix" — legacy prefix matching behaviour.
			prefix := strings.TrimRight(p.PathMatcher, "/*")
			if prefix != "" {
				matchObj["path"] = []any{prefix, prefix + "/*"}
			}
		}
	}
	// v2.12.21: every response-side `headers` operation must be deferred so
	// it runs AFTER the next handler (typically reverse_proxy) writes its
	// response. Caddy's default is request-side: a non-deferred
	// `response.delete` fires BEFORE the upstream is even called, so the
	// header doesn't exist yet and the delete is a no-op — the upstream's
	// value then flows through to the client unchanged. Same gotcha for
	// `response.set`: it lands in the empty response, then the upstream's
	// value arrives and (depending on Caddy's writer impl) either overrides
	// or duplicates ours. Deferring is the universally correct choice for
	// response ops on a reverse-proxy route, so apply it post hoc instead
	// of re-wiring every emitter throughout this 1500-line function.
	// Concrete bug this fixes: Settings → "Globally stripped response
	// headers" with `X-Frame-Options` was emitting the right handler shape
	// but the upstream's `X-Frame-Options: SAMEORIGIN` still leaked through
	// to the client, breaking iframe embedding for every host this affects.
	for _, h := range handlers {
		hMap, ok := h.(map[string]any)
		if !ok || hMap["handler"] != "headers" {
			continue
		}
		if resp, ok := hMap["response"].(map[string]any); ok && resp != nil {
			resp["deferred"] = true
		}
	}
	return map[string]any{
		"match":    []any{matchObj},
		"handle":   handlers,
		"terminal": true,
	}
}

// parseCIDRList splits a comma-separated CIDR string and trims whitespace.
func parseCIDRList(s string) []string {
	// Split on commas, newlines and whitespace so the UI's "one per line or
	// comma-separated" guidance can't fold entries into one malformed CIDR that
	// Caddy would reject on the next sync (issue #100 review).
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// v2.63.2 (issue #129): every CaddyUI IP check — host and redirect allowlists,
// blocklists, block-private-IPs, the global blocklist and the maintenance
// bypass list — matches Caddy's client_ip rather than remote_ip. Without
// Settings › Security → Trusted proxy IPs/CIDRs the two are identical (the
// address of the connection, so headers cannot spoof it); with trusted proxies
// set, client_ip is the visitor's address taken from X-Forwarded-For (or the
// configured client IP headers) — the only way an allowlist can work behind a
// load balancer. remote_ip always saw the balancer, so allowlists either let
// everyone in or nobody.

// ipAllowlistSubroute returns a Caddy subroute handler that responds 403 to
// any request whose client IP is not in the given CIDR allowlist.
func ipAllowlistSubroute(cidrList []string) map[string]any {
	ranges := make([]any, len(cidrList))
	for i, c := range cidrList {
		ranges[i] = c
	}
	return map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{
				"match": []any{map[string]any{
					"not": []any{map[string]any{
						"client_ip": map[string]any{"ranges": ranges},
					}},
				}},
				"handle":   []any{denyForbidden()},
				"terminal": true,
			},
		},
	}
}

// ipBlocklistSubroute returns a Caddy subroute handler that responds 403 to
// any request whose client IP matches one of the listed CIDR ranges.
func ipBlocklistSubroute(cidrList []string) map[string]any {
	ranges := make([]any, len(cidrList))
	for i, c := range cidrList {
		ranges[i] = c
	}
	return map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{
				"match": []any{map[string]any{
					"client_ip": map[string]any{"ranges": ranges},
				}},
				"handle":   []any{denyForbidden()},
				"terminal": true,
			},
		},
	}
}

// BuildGlobalBlocklistRoute builds a single top-level route that returns 403 to
// any request from the given CIDR ranges, regardless of host (issue #100).
// Prepended ahead of host routing so a globally-blocked IP is rejected before it
// reaches any site. Returns nil when the parsed list is empty.
func BuildGlobalBlocklistRoute(raw string) map[string]any {
	cidrList := parseCIDRList(raw)
	if len(cidrList) == 0 {
		return nil
	}
	ranges := make([]any, len(cidrList))
	for i, c := range cidrList {
		ranges[i] = c
	}
	return map[string]any{
		"match":    []any{map[string]any{"client_ip": map[string]any{"ranges": ranges}}},
		"handle":   []any{denyForbidden()},
		"terminal": true,
	}
}

// BuildRedirectRoute constructs a single route for a redirection host.
// v2.9.13: prepends IP allowlist subroute and/or maintenance-mode handler
// before the redirect static_response when those features are enabled.
func BuildRedirectRoute(r models.RedirectionHost) map[string]any {
	domains := models.NormalizeHostnames(r.DomainList())
	scheme := r.ForwardScheme
	if scheme == "auto" || scheme == "" {
		scheme = "{http.request.scheme}"
	}
	path := ""
	if r.PreservePath {
		// v2.9.230: redirect_strip_path_prefix. T-1090: the prefix is
		// removed by a uri rewrite (whole path segments only) placed just
		// before the host-wide redirect, so {http.request.uri} here is the
		// stripped path plus ?query. v2.10.0-v2.69.4 used
		// {http.request.uri.path.suffix-after.*}{http.request.uri.search},
		// which Caddy does not know and sent as literal text.
		path = "{http.request.uri}"
	}
	// v2.9.231: redirect_wildcard_subdomain — substitute first hostname
	// label (the `*` part of *.old.com) into the destination if requested.
	// User puts `{labels.0}.new.example.com` in the destination and Caddy
	// expands it at request time.
	destDomain := r.ForwardDomain
	if r.RedirectWildcardSubdomain {
		// Replace literal '*.' if user put one in the destination,
		// otherwise leave it — they may already have written
		// {http.request.host.labels.0} themselves.
		destDomain = strings.Replace(destDomain, "*", "{http.request.host.labels.0}", 1)
	}
	location := fmt.Sprintf("%s://%s%s", scheme, destDomain, path)
	if scheme == "{http.request.scheme}" {
		location = fmt.Sprintf("{http.request.scheme}://%s%s", destDomain, path)
	}
	statusCode := r.ForwardHTTPCode
	if statusCode == 0 {
		statusCode = 301
	}
	// v2.9.232: sunset_at — after the configured ISO date, every request
	// to this redirect returns 410 Gone instead of redirecting. Comparison
	// is purely date-vs-date in UTC; if today >= sunset, we early-return a
	// 410 handler before any redirect plumbing runs.
	if sunset := strings.TrimSpace(r.SunsetAt); sunset != "" {
		if t, err := time.Parse("2006-01-02", sunset); err == nil {
			today := time.Now().UTC().Truncate(24 * time.Hour)
			if !today.Before(t) {
				return map[string]any{
					"match": []any{map[string]any{"host": asIfaceStrings(domains)}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 410,
						"body":        "This URL has been retired.",
					}},
					"terminal": true,
				}
			}
		}
	}

	var handlers []any

	// v2.9.26: advanced_config — raw JSON array of handlers injected before security checks.
	if strings.TrimSpace(r.AdvancedConfig) != "" {
		var adv []any
		if err := json.Unmarshal([]byte(r.AdvancedConfig), &adv); err == nil {
			handlers = append(handlers, adv...)
		}
	}

	// v2.9.21: IP blocklist — deny matching IPs with 403 before the redirect fires.
	if r.IPBlocklist != "" {
		if blockRanges, _ := clientIPRanges(r.IPBlocklist); len(blockRanges) > 0 {
			handlers = append(handlers, ipBlocklistSubroute(blockRanges))
		}
	}

	// IP allowlist: deny non-matching IPs before the redirect fires.
	if r.AccessList != "" {
		if allowed, dropped := clientIPRanges(r.AccessList); len(allowed) == 0 && dropped {
			handlers = append(handlers, denyAllSubroute()) // T-1010: fail closed
		} else if len(allowed) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{
					map[string]any{
						"match": []any{map[string]any{
							"not": []any{map[string]any{
								"client_ip": map[string]any{"ranges": allowed},
							}},
						}},
						"handle":   []any{denyForbidden()},
						"terminal": true,
					},
				},
			})
		}
	}

	// Maintenance mode: respond with configured status code and skip the redirect.
	if r.MaintenanceMode {
		msg := r.MaintenanceMsg
		if msg == "" {
			msg = "Service temporarily unavailable for maintenance."
		}
		statusCode := r.MaintenanceStatusCode
		if statusCode == 0 {
			statusCode = 503
		}
		handlers = append(handlers, map[string]any{
			"handler":     "static_response",
			"status_code": statusCode,
			"body":        msg,
		})
		// Return early — don't add redirect handler below.
		return map[string]any{
			"match":    []any{map[string]any{"host": asIfaceStrings(domains)}},
			"handle":   handlers,
			"terminal": true,
		}
	}

	// v2.9.24: HSTS — inject Strict-Transport-Security on redirect responses.
	if r.HSTSMaxAgeSec > 0 {
		hsts := fmt.Sprintf("max-age=%d", r.HSTSMaxAgeSec)
		if r.HSTSIncludeSubdomains {
			hsts += "; includeSubDomains"
		}
		if r.HSTSPreload {
			hsts += "; preload"
		}
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"set": map[string]any{
					"Strict-Transport-Security": []any{hsts},
				},
			},
		})
	}

	// v2.9.20: custom response headers injected before the redirect fires.
	if respHdrs := r.CustomRespHeaderMap(); len(respHdrs) > 0 {
		setHdrs := map[string]any{}
		delHdrs := []any{}
		for _, k := range sortedKeys(respHdrs) { // T-1404: "delete" is a JSON array
			v := respHdrs[k]
			if v == "" {
				delHdrs = append(delHdrs, k)
			} else {
				setHdrs[k] = []any{v}
			}
		}
		respOp := map[string]any{}
		if len(setHdrs) > 0 {
			respOp["set"] = setHdrs
		}
		if len(delHdrs) > 0 {
			respOp["delete"] = delHdrs
		}
		handlers = append(handlers, map[string]any{"handler": "headers", "response": respOp})
	}

	// v2.9.229: path-based redirect rules. When the row has any rules in
	// redirect_rules, each rule is materialised as an inner subroute with
	// its own path matcher; the host-wide redirect below acts as the
	// catch-all fallback. Rule entries shape:
	//   {path: "/old/*", code: 301, destination: "https://new.example.com{uri}"}
	// Caddy's {uri}, {http.request.uri}, etc. placeholders work in the
	// destination string. Rules without a destination produce a static
	// status response instead (so 410 Gone for deleted resources is
	// expressible as `code: 410, destination: ""`).
	if rules := r.RedirectRuleList(); len(rules) > 0 {
		ruleRoutes := []any{}
		for _, rule := range rules {
			if rule.Path == "" {
				continue
			}
			code := rule.Code
			if code == 0 {
				code = 301
			}
			var ruleHandle map[string]any
			if rule.Destination == "" {
				// No destination → static response with the configured
				// status code (handy for 404/410 on retired endpoints).
				ruleHandle = map[string]any{
					"handler":     "static_response",
					"status_code": code,
				}
			} else {
				ruleHandle = map[string]any{
					"handler": "static_response",
					"headers": map[string]any{
						"Location": []any{rule.Destination},
					},
					"status_code": code,
				}
			}
			ruleRoutes = append(ruleRoutes, map[string]any{
				"match":    []any{map[string]any{"path": []any{rule.Path}}},
				"handle":   []any{ruleHandle},
				"terminal": true,
			})
		}
		if len(ruleRoutes) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes":  ruleRoutes,
			})
		}
	}

	// The host-wide default redirect — runs after any per-path rules above
	// fall through (or as the only handler when redirect_rules is empty).
	if r.PreservePath {
		if rw := stripPrefixRewrite(r.RedirectStripPathPrefix); rw != nil {
			handlers = append(handlers, rw)
		}
	}
	handlers = append(handlers, map[string]any{
		"handler": "static_response",
		"headers": map[string]any{
			"Location": []any{location},
		},
		"status_code": statusCode,
	})

	return map[string]any{
		"match":    []any{map[string]any{"host": asIfaceStrings(domains)}},
		"handle":   handlers,
		"terminal": true,
	}
}

// Trailing-slash redirect patterns (T-1090, T-1096). Caddy's path_regexp
// matches the decoded, cleaned path (path.Clean, so "//evil" and
// "/%2F%2Fevil" both arrive as "/evil"), and the redirect's Location is the
// capture, so these patterns decide what can appear in Location.
//
// A Location that starts with "/" stays on this host unless a browser reads
// it as "//host": browsers treat "\" as "/" and drop tab, CR and LF anywhere
// in a URL, so "/\evil.com" and "/<TAB>/evil.com" both go to evil.com. The
// first character after the leading "/" therefore may not be "/", "\", a
// control character or a space. The rest may not hold "\" or a control
// character either, and the capture also refuses "%", "?" and "#": the
// capture is the DECODED path, so "/a%3Fb/" would redirect to "/a?b" (a
// different resource). Such paths are simply not redirected.
const (
	tsFirst = `[^/\\\x00-\x20\x7f%?#]` // first char of the first segment
	tsRest  = `[^\\\x00-\x1f\x7f%?#]`  // any later char
	// tsFirstNoDot / tsRestNoDot: "add" skips paths with a dot (a file
	// extension), as it has since v2.9.61.
	tsFirstNoDot = `[^./\\\x00-\x20\x7f%?#]`
	tsRestNoDot  = `[^.\\\x00-\x1f\x7f%?#]`
	tsLastNoDot  = `[^./\\\x00-\x1f\x7f%?#]` // last char of "add": no "/"

	// trailingSlashAddPattern: "/a/b" → "/a/b/". No dot anywhere, no
	// trailing slash.
	trailingSlashAddPattern = `^(/` + tsFirstNoDot + `(?:` + tsRestNoDot + `*` + tsLastNoDot + `)?)$`
	// trailingSlashRemovePattern: "/a/b/" → "/a/b". Not the root.
	trailingSlashRemovePattern = `^(/` + tsFirst + tsRest + `*)/$`
)

// stripPrefixRewrite returns a rewrite handler that removes prefix from the
// start of the request path, at a path-segment boundary only ("/old" strips
// "/old" and "/old/x" but not "/older"), always leaving a path that starts
// with "/". Nil when the prefix is empty or "/". T-1090.
//
// Caddy's rewrite path_regexp runs on the request's ESCAPED path
// (r.URL.EscapedPath()) and the match is case-sensitive, so "/old" does not
// strip "/Old/a" or "/%6Fld/a"; those redirect with their path unchanged.
// That only leaves the prefix in place: Location is still the configured
// destination host plus a path.
func stripPrefixRewrite(prefix string) map[string]any {
	pfx := strings.TrimRight(strings.TrimSpace(prefix), "/")
	if pfx == "" {
		return nil
	}
	if !strings.HasPrefix(pfx, "/") {
		pfx = "/" + pfx
	}
	return map[string]any{
		"handler": "rewrite",
		"path_regexp": []any{map[string]any{
			"find":    "^" + regexp.QuoteMeta(pfx) + "(/|$)",
			"replace": "/",
		}},
	}
}

// BuildRoutes is kept as a convenience for callers that don't need per-host
// advanced handlers (e.g. importer/tests). syncCaddy uses the per-route helpers
// directly so it can splice in adapted AdvancedConfig.
func BuildRoutes(proxies []models.ProxyHost, redirects []models.RedirectionHost) []any {
	routes := []any{}
	for _, p := range proxies {
		if !p.Enabled || len(p.DomainList()) == 0 {
			continue
		}
		routes = append(routes, BuildProxyRoute(p, nil))
	}
	for _, r := range redirects {
		if !r.Enabled || len(r.DomainList()) == 0 {
			continue
		}
		routes = append(routes, BuildRedirectRoute(r))
	}
	return routes
}

// denyDotfilesSubroute returns a subroute that blocks any request whose URI
// path contains a segment starting with "." (hidden files and directories,
// e.g. /.env, /.git/config, /foo/.htpasswd). Returns 403 Forbidden.
func denyDotfilesSubroute() map[string]any {
	return map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{
				"match": []any{
					map[string]any{
						"path_regexp": map[string]any{
							"pattern": `(?i)(?:^|/)\.`,
						},
					},
				},
				"handle": []any{
					denyForbidden(),
				},
				"terminal": true,
			},
		},
	}
}

// ExploitBlockerSubroute returns a subroute handler that returns 403 for common
// exploit-probing paths. Used by proxy hosts and optionally by raw routes that
// opt in via the BlockCommonExploits flag.
func ExploitBlockerSubroute() map[string]any {
	return map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{
				"match": []any{
					map[string]any{
						"path": []any{
							"/.env*", "/wp-admin*", "/wp-login*",
							"/phpmyadmin*", "/.git/*", "/xmlrpc.php",
						},
					},
				},
				"handle": []any{
					denyForbidden(),
				},
				"terminal": true,
			},
		},
	}
}

// BuildTLSConnectionPolicies returns per-SNI TLS connection policies for proxy
// hosts that have TLSMinVersion and/or client certificate authentication
// (mTLS) set. Returns nil when no enabled host needs either (caller skips
// writing the key to Caddy). When non-empty, the last element is always an
// empty catch-all {} so Caddy applies its default TLS settings to every other
// hostname — without it Caddy would only serve TLS for explicitly matched SNIs.
//
// Client auth lives here rather than in the route because that is where Caddy
// puts it: the handshake is decided per connection, long before any route
// matches. This is what a `tls { client_auth ... }` block in a Caddyfile
// adapts to (discussion #137).
func BuildTLSConnectionPolicies(proxies []models.ProxyHost) []any {
	var policies []any
	for _, p := range proxies {
		if !p.Enabled {
			continue
		}
		clientAuth := buildClientAuthentication(p)
		if p.TLSMinVersion == "" && clientAuth == nil {
			continue
		}
		domains := p.DomainList()
		if len(domains) == 0 {
			continue
		}
		snis := make([]any, len(domains))
		for i, d := range domains {
			snis[i] = d
		}
		policy := map[string]any{"match": map[string]any{"sni": snis}}
		if p.TLSMinVersion != "" {
			policy["protocol_min"] = "tls" + p.TLSMinVersion // e.g. "tls1.2"
		}
		if clientAuth != nil {
			policy["client_authentication"] = clientAuth
		}
		policies = append(policies, policy)
	}
	if len(policies) == 0 {
		return nil
	}
	// Catch-all: without this Caddy would refuse TLS for unmatched SNIs.
	policies = append(policies, map[string]any{})
	return policies
}

// buildClientAuthentication returns the client_authentication object for a
// host's TLS connection policy, or nil when mTLS is off for that host.
//
// The trust pool uses Caddy's `file` CA provider with `pem_files` — the shape
// `tls { client_auth { trust_pool file ... } }` adapts to. The files are read
// by Caddy inside the Caddy container, not by CaddyUI, so these are paths as
// Caddy sees them.
func buildClientAuthentication(p models.ProxyHost) map[string]any {
	if !p.ClientAuthEnabled() {
		return nil
	}
	ca := map[string]any{"mode": p.ClientAuthMode}
	if files := p.ClientAuthCAFileList(); len(files) > 0 {
		pemFiles := make([]any, len(files))
		for i, f := range files {
			pemFiles[i] = f
		}
		ca["ca"] = map[string]any{
			"provider":  "file",
			"pem_files": pemFiles,
		}
	}
	return ca
}

// denyResponse builds the static_response handler CaddyUI uses whenever it
// refuses a request itself — IP allowlists and blocklists, blocked methods,
// blocked paths, blocked agents and the rest.
//
// v2.68.1 (issue #148): these used to emit a status code and nothing else.
// A bodiless response with no Content-Type is legal, but a browser has
// nothing to render and nothing to go on, and mobile Safari and Edge react by
// offering the empty response as a `document.txt` download rather than
// showing a denial page. An explicit short body and content type fixes that
// without inventing a styled error page inside generated config.
//
// Extra headers (an Allow list on a 405, say) are merged in by the caller.
func denyResponse(status int, body string, extraHeaders map[string]any) map[string]any {
	headers := map[string]any{
		"Content-Type": []any{"text/plain; charset=utf-8"},
	}
	for k, v := range extraHeaders {
		headers[k] = v
	}
	return map[string]any{
		"handler":     "static_response",
		"status_code": status,
		// Trailing newline so the body reads correctly in a terminal too.
		"body":    body + "\n",
		"headers": headers,
	}
}

// denyForbidden is the common case: a plain 403 with a readable body.
func denyForbidden() map[string]any {
	return denyResponse(403, "403 Forbidden", nil)
}

// methodStrings converts a []any of method strings back to []string for the
// Allow header in allowed_methods 405 responses.
func methodStrings(in []any) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func asIfaceStrings(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// maintenanceStatusCode returns a valid maintenance HTTP status code.
// Valid values are 429, 502, 503 (default), 520.
func maintenanceStatusCode(code int) int {
	switch code {
	case 429, 502, 520:
		return code
	default:
		return 503
	}
}

// msgOrDefault returns msg if non-empty, otherwise returns def.
func msgOrDefault(msg, def string) string {
	if msg != "" {
		return msg
	}
	return def
}

// htmlEscape escapes special HTML characters to prevent injection.
func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&#34;")
	return s
}

// parseHeaderReplaceRules parses newline-separated "Name|regexp|replacement"
// lines into a Caddy headers handler replace map. Lines that don't have exactly
// two '|' separators are skipped. Multiple rules for the same header name are
// merged into a single slice.
func parseHeaderReplaceRules(raw string) map[string][]any {
	out := map[string][]any{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		pattern := strings.TrimSpace(parts[1])
		replacement := parts[2] // preserve trailing spaces in replacement
		if name == "" || pattern == "" {
			continue
		}
		// T-0981 review: a pattern Caddy compiles at load and can't is left
		// out; it would make Caddy refuse the whole server config.
		if HeaderReplacePatternError(pattern) != nil {
			continue
		}
		out[name] = append(out[name], map[string]any{
			"search_regexp": pattern,
			"replace":       replacement,
		})
	}
	return out
}

// buildForwardAuthHandler returns the Caddy JSON for a proxy host's forward
// auth (v2.59.5, issues #124/#125). "forward_auth" is a Caddyfile DIRECTIVE, not
// a JSON handler module — CaddyUI used to emit {"handler":"forward_auth"} and
// Caddy rejected the whole config with "unknown module:
// http.handlers.forward_auth", so forward auth has never worked since v2.9.27.
// This is exactly what the directive expands to (checked against Caddy's own
// /adapt output): a reverse_proxy to the auth service that rewrites the method
// and URI, tells it the original method/URI, and — on a 2xx answer only — copies
// the chosen response headers onto the request that continues to the real
// upstream. A non-2xx answer is relayed to the client by reverse_proxy's default.
// Each copied header is deleted from the incoming request first, so a client can
// never supply one itself.
//
// An unusable URL fails CLOSED: the host answers 503 instead of silently
// serving without authentication.
func buildForwardAuthHandler(p models.ProxyHost) map[string]any {
	u, err := url.Parse(strings.TrimSpace(p.ForwardAuthURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return map[string]any{
			"handler":     "static_response",
			"status_code": 503,
			"body":        "Forward auth is misconfigured for this host.",
		}
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	uri := u.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	if u.RawQuery != "" {
		uri += "?" + u.RawQuery
	}
	method := strings.ToUpper(strings.TrimSpace(p.ForwardAuthMethod))
	if method == "" {
		method = "GET"
	}

	var copyRoutes []any
	copyRoutes = append(copyRoutes, map[string]any{"handle": []any{map[string]any{"handler": "vars"}}})
	for _, h := range strings.Split(p.ForwardAuthCopyHeaders, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		dest := p.ForwardAuthHeadersPrefix + h
		src := "{http.reverse_proxy.header." + h + "}"
		copyRoutes = append(copyRoutes,
			map[string]any{"handle": []any{map[string]any{
				"handler": "headers",
				"request": map[string]any{"delete": []any{dest}},
			}}},
			map[string]any{
				"handle": []any{map[string]any{
					"handler": "headers",
					"request": map[string]any{"set": map[string]any{dest: []any{src}}},
				}},
				"match": []any{map[string]any{"not": []any{map[string]any{
					"vars": map[string]any{src: []any{""}},
				}}}},
			})
	}

	handler := map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": []any{map[string]any{"dial": net.JoinHostPort(u.Hostname(), port)}},
		"rewrite":   map[string]any{"method": method, "uri": uri},
		"headers": map[string]any{"request": map[string]any{"set": map[string]any{
			"X-Forwarded-Method": []any{"{http.request.method}"},
			"X-Forwarded-Uri":    []any{"{http.request.uri}"},
		}}},
		"handle_response": []any{map[string]any{
			"match":  map[string]any{"status_code": []any{2}},
			"routes": copyRoutes,
		}},
	}
	if u.Scheme == "https" {
		handler["transport"] = map[string]any{"protocol": "http", "tls": map[string]any{}}
	}
	return handler
}

// BuildWAFDirectives renders the SecLang for a profile's WAF choice: Coraza's
// recommended base, optionally the OWASP Core Rule Set at the chosen paranoia
// level, the engine mode, and the operator's own directives in two slots that
// follow the CRS layout (REQUEST-900 before the rules, RESPONSE-999 after):
//
//   - PreDirectives go after crs-setup and before the rules are included.
//     Coraza evaluates rules in declaration order within a phase, so a runtime
//     exclusion (ctl:ruleRemoveById, ctl:ruleRemoveTargetById) or a CRS setting
//     (setvar:tx.allowed_request_content_type…) must be declared before the rules
//     it affects; written after them it is evaluated too late for every rule of
//     its own phase or an earlier one, silently.
//   - Directives go last: config-time changes (SecRuleRemoveById,
//     SecRuleUpdateTargetById) act on rules already loaded, so they only work
//     after the include.
func BuildWAFDirectives(w *models.WAFSettings) string {
	var b strings.Builder
	b.WriteString("Include @coraza.conf-recommended\n")
	pre := strings.TrimSpace(w.PreDirectives)
	if w.CRS {
		b.WriteString("Include @crs-setup.conf.example\n")
		if w.Paranoia > 1 {
			fmt.Fprintf(&b, "SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d\"\n", w.Paranoia)
		}
		if pre != "" {
			b.WriteString(pre)
			b.WriteString("\n")
		}
		b.WriteString("Include @owasp_crs/*.conf\n")
	} else if pre != "" {
		// No rule set to come before: the slot still precedes the engine line
		// and the after-slot, so the relative order the operator chose holds.
		b.WriteString(pre)
		b.WriteString("\n")
	}
	if w.Mode == models.WAFModeBlock {
		b.WriteString("SecRuleEngine On\n")
	} else {
		b.WriteString("SecRuleEngine DetectionOnly\n")
	}
	if extra := strings.TrimSpace(w.Directives); extra != "" {
		b.WriteString(extra)
		b.WriteString("\n")
	}
	return b.String()
}

// BuildWAFHandler is the coraza-caddy handler (module http.handlers.waf).
//
// load_owasp_crs is always true (T-0981): in coraza-caddy it only mounts the
// embedded rule files so "@" includes resolve; it loads no rules by itself.
// BuildWAFDirectives always includes @coraza.conf-recommended, so with it
// false a profile with the Core Rule Set off made Caddy refuse the whole
// config ("open @coraza.conf-recommended: no such file or directory"). The
// CRS rules are still loaded only by the "Include @owasp_crs/*.conf" line,
// which BuildWAFDirectives writes only when CRS is on.
func BuildWAFHandler(w *models.WAFSettings) map[string]any {
	return map[string]any{
		"handler":        "waf",
		"load_owasp_crs": true,
		"directives":     BuildWAFDirectives(w),
	}
}

// wafProbeCaddyfile adapts only when the Coraza module is compiled in.
const wafProbeCaddyfile = "{\n\torder coraza_waf first\n}\n:65530 {\n\tcoraza_waf {\n\t\tdirectives `SecRuleEngine Off`\n\t}\n}\n"

// HasWAFModule reports whether this Caddy has the Coraza WAF module. It uses
// /adapt, which never applies anything (a /load probe would reconfigure the live
// server — Caddy ignores validate_only). known is false when Caddy could not be
// asked, in which case callers should not block on it.
func (c *Client) HasWAFModule() (present, known bool) {
	_, err := c.Adapt(wafProbeCaddyfile)
	if err == nil {
		return true, true
	}
	msg := err.Error()
	if strings.Contains(msg, "not a registered directive") || strings.Contains(msg, "unrecognized directive") || strings.Contains(msg, "unrecognized global option") {
		return false, true
	}
	return false, false
}

// CacheMaxEntries and CacheMaxBodyBytes bound the cache's memory. Otter counts
// entries, not bytes, and Souin stores two per response, so together they are
// the limit: in tests a flood of 255 KB files stayed around 640 MB.
const (
	CacheMaxEntries   = 2000
	CacheMaxBodyBytes = 256 * 1024
)

// cacheBackendTimeout is how long the cache waits for the upstream. Souin's own
// default of 10 seconds would turn a slow file into a 504.
const cacheBackendTimeout = "120s"

// cacheNoCCHeader marks, between the cache handler and the outer headers
// handler of BuildCacheSubroute, a response the upstream sent without
// Cache-Control. It never reaches the client.
const cacheNoCCHeader = "X-Caddyui-No-Cache-Control"

// BuildCacheHandler is the Souin cache handler (module http.handlers.cache,
// caddyserver/cache-handler) of one proxy host, in the shape its Caddyfile
// adapter produces: the settings live under Configuration.DefaultCache.
//
// The defaults are deliberately strict for a shared cache:
//   - key: every host has its own namespace, and the path is the one the
//     visitor asked for. All cache handlers of a Caddy share one storage, and
//     Souin's default key uses the Host header and path as rewritten for the
//     upstream, so two hosts that send the same Host, or strip a path prefix,
//     would serve each other's files.
//   - default_cache_control "no-store": Souin treats a response with no
//     Cache-Control as public unless told otherwise.
//   - allowed_http_verbs GET/HEAD only (also enforced by the subroute
//     matcher, in case a cache-handler build ignores the field).
//   - otter: the storage. Without it Souin uses a map that never stops
//     growing, and only logs an error when the module is missing, which is
//     why HasCacheModule asks for the tester module that brings both.
//   - SurrogateKeyDisabled: the tag index grows with every new URL and is
//     never trimmed. The spelling matters: cache-handler has no JSON tag for
//     it, and "disable_surrogate_key" is ignored.
//   - disable_coalescing: Souin otherwise merges concurrent requests for
//     the same URL and hands everyone the first response, even with
//     no-store, so visitors identified by an API key header or client IP
//     could get each other's pages.
//   - No stale window: with "stale" set, Souin v1.7.9 can send a file twice in
//     one response (darkweak/souin#846), and Otter drops the body too early
//     anyway (darkweak/storages#70).
func BuildCacheHandler(c *models.CacheSettings, hostID int64) map[string]any {
	// cache-handler v0.17.0 silently ignores handler-level ttl/
	// default_cache_control (it only copies them when the default cache is
	// nil, which never happens); the Caddyfile adapter's shape under
	// Configuration.DefaultCache is the one that takes effect.
	return map[string]any{
		"handler": "cache",
		"Configuration": map[string]any{
			"SurrogateKeyDisabled": true,
			"DefaultCache": map[string]any{
				"ttl":                      fmt.Sprintf("%ds", c.TTLSeconds),
				"allowed_http_verbs":       []any{"GET", "HEAD"},
				"default_cache_control":    "no-store",
				"max_cacheable_body_bytes": CacheMaxBodyBytes,
				"disable_coalescing":       true,
				"timeout":                  map[string]any{"backend": cacheBackendTimeout},
				"key": map[string]any{
					"template": fmt.Sprintf("host%d-{http.request.method}-{http.request.scheme}-{http.request.host}-{http.request.orig_uri}", hostID),
				},
				"otter": map[string]any{
					"found":         true,
					"configuration": map[string]any{"size": CacheMaxEntries},
				},
			},
		},
	}
}

// BuildCacheSubroute wraps the cache handler in a subroute whose matcher
// only lets cacheable-shaped requests reach it: GET/HEAD for a path matching
// the profile's include regexp (static files by default), without an
// Authorization or Cookie header and outside the exclude regexp. Everything
// else falls through to the next handler (the reverse proxy) untouched, so a
// credentialed response can neither be stored nor answered from the cache.
//
// cache-handler holds a response in memory until it is complete, even one it
// will not store (the size cap is only checked afterwards), so the include
// matcher is what keeps a 300 MB download or an event stream out. The
// exclude regexp is enforced here rather than through Souin's regex.exclude:
// it stays per-profile and bypasses the cache instead of only excluding
// storage. Both see the path as rewritten for the upstream.
//
// The headers handlers around the cache change the upstream's response before
// Souin reads it (the last one first), and the client's on the way out.
func BuildCacheSubroute(c *models.CacheSettings, hostID int64) map[string]any {
	include := strings.TrimSpace(c.IncludeRegex)
	if include == "" {
		include = models.DefaultCacheIncludeRegex
	}
	not := []any{
		map[string]any{"header_regexp": map[string]any{"Authorization": map[string]any{"pattern": "."}}},
		map[string]any{"header_regexp": map[string]any{"Cookie": map[string]any{"pattern": "."}}},
	}
	if strings.TrimSpace(c.ExcludeRegex) != "" {
		not = append(not, map[string]any{"path_regexp": map[string]any{"pattern": c.ExcludeRegex}})
	}
	onResponse := func(require, set map[string]any, del ...any) map[string]any {
		ops := map[string]any{"deferred": true}
		if require != nil {
			ops["require"] = map[string]any{"headers": require}
		}
		if set != nil {
			ops["set"] = set
		}
		if len(del) > 0 {
			ops["delete"] = del
		}
		return map[string]any{"handler": "headers", "response": ops}
	}
	return map[string]any{
		"handler": "subroute",
		"routes": []any{map[string]any{
			"match": []any{map[string]any{
				"method":      []any{"GET", "HEAD"},
				"path_regexp": map[string]any{"pattern": include},
				"not":         not,
			}},
			"handle": []any{
				// Out: Souin writes default_cache_control into the client's
				// response. Without this, browsers would stop caching files
				// the upstream sends without Cache-Control.
				onResponse(map[string]any{cacheNoCCHeader: []any{"1"}}, nil, "Cache-Control", cacheNoCCHeader),
				BuildCacheHandler(c, hostID),
				onResponse(map[string]any{"Cache-Control": nil}, map[string]any{"Cache-Control": []any{"no-store"}, cacheNoCCHeader: []any{"1"}}),
				// A response carrying Set-Cookie must never be stored and
				// replayed to the next visitor. Souin reads the three CDN
				// headers before Cache-Control, so they go too.
				onResponse(map[string]any{"Set-Cookie": []any{}}, map[string]any{"Cache-Control": []any{"private"}},
					"Souin-Cache-Control", "Surrogate-Control", "CDN-Cache-Control"),
				// Souin stores a no-store response that also has an Expires.
				onResponse(map[string]any{"Cache-Control": []any{"*no-store*"}}, nil, "Expires"),
				// The upstream must not steer the cache: an X-Souin-Storer
				// with an unknown name crashes the whole Caddy (souin v1.7.9).
				onResponse(nil, nil, "X-Souin-*", cacheNoCCHeader),
			},
		}},
	}
}

// cacheProbeCaddyfile adapts only on a Caddy with caddymodules/cachetester,
// which brings the cache handler and its size-limited storage together. The
// "cache" directive alone would not do: Caddy adapts and even loads a config
// that names a missing storage.
const cacheProbeCaddyfile = "{\n\tcaddyui_cache_tester\n}\n:65532 {\n\trespond \"ok\"\n}\n"

// HasCacheModule reports whether this Caddy can run the experimental HTTP
// cache. Like HasWAFModule it only uses /adapt, which never applies anything.
// known is false when Caddy could not be asked, in which case callers should
// not block on it.
func (c *Client) HasCacheModule() (present, known bool) {
	_, err := c.Adapt(cacheProbeCaddyfile)
	if err == nil {
		return true, true
	}
	if strings.Contains(err.Error(), "unrecognized global option") {
		return false, true
	}
	return false, false
}

// crowdSecProbeCaddyfile adapts only when the CrowdSec bouncer is compiled
// in: the global option is the crowdsec app, the directive is
// http.handlers.crowdsec. /adapt does not provision, so the placeholder LAPI
// address is never contacted.
const crowdSecProbeCaddyfile = "{\n\tcrowdsec {\n\t\tapi_url http://127.0.0.1:8080\n\t\tapi_key caddyui-module-probe\n\t}\n}\n:65531 {\n\troute {\n\t\tcrowdsec\n\t}\n}\n"

// HasCrowdSecModule reports whether this Caddy has the CrowdSec app and HTTP
// handler (T-0965). Like HasWAFModule it only uses /adapt, which never
// applies anything. Before T-0965 the check loaded a throwaway
// caddyui_crowdsec_probe server into the live config, where it stayed. known
// is false when Caddy could not be asked.
func (c *Client) HasCrowdSecModule() (present, known bool) {
	_, err := c.Adapt(crowdSecProbeCaddyfile)
	if err == nil {
		return true, true
	}
	msg := err.Error()
	if strings.Contains(msg, "not a registered directive") || strings.Contains(msg, "unrecognized directive") || strings.Contains(msg, "unrecognized global option") {
		return false, true
	}
	return false, false
}

// AppSecProbeOptions are the AppSec options of the crowdsec app CaddyUI is
// about to push (issue #183); HasAppSecModule asks Caddy about those it uses.
type AppSecProbeOptions struct {
	MaxBody  bool // appsec_max_body_bytes
	Timeout  bool // appsec_timeout
	FailOpen bool // appsec_fail_open
}

// appSecProbeCaddyfile adapts only when this Caddy's CrowdSec bouncer has
// the AppSec options in opts and the http.handlers.appsec handler
// (caddy-crowdsec-bouncer v0.15 has all of them). Like
// crowdSecProbeCaddyfile, /adapt does not provision, so the placeholder
// addresses are never contacted.
func appSecProbeCaddyfile(opts AppSecProbeOptions) string {
	var b strings.Builder
	b.WriteString("{\n\tcrowdsec {\n\t\tapi_url http://127.0.0.1:8080\n\t\tapi_key caddyui-module-probe\n\t\tappsec_url http://127.0.0.1:7422\n")
	if opts.MaxBody {
		b.WriteString("\t\tappsec_max_body_bytes 1024\n")
	}
	if opts.Timeout {
		b.WriteString("\t\tappsec_timeout 2s\n")
	}
	if opts.FailOpen {
		b.WriteString("\t\tappsec_fail_open\n")
	}
	b.WriteString("\t}\n}\n:65531 {\n\troute {\n\t\tcrowdsec\n\t\tappsec\n\t}\n}\n")
	return b.String()
}

// HasAppSecModule reports whether this Caddy has the CrowdSec AppSec handler
// and the AppSec app options in opts, asking through /adapt only, as
// HasCrowdSecModule does. known is false when Caddy could not be asked.
func (c *Client) HasAppSecModule(opts AppSecProbeOptions) (present, known bool) {
	_, err := c.Adapt(appSecProbeCaddyfile(opts))
	if err == nil {
		return true, true
	}
	msg := err.Error()
	if strings.Contains(msg, "not a registered directive") || strings.Contains(msg, "unrecognized directive") ||
		strings.Contains(msg, "unrecognized global option") || strings.Contains(msg, "invalid configuration token") {
		return false, true
	}
	return false, false
}

// maxSanitizedCaddyError is the most of a Caddy error SanitizeCaddyError
// keeps.
const maxSanitizedCaddyError = 600

// goSourceRefRe matches what Caddy's internals look like in an error: a Go
// source file with its line, and the module paths of a stack frame.
var goSourceRefRe = regexp.MustCompile(`(?:[\w./@~+-]*/)?[\w.-]+\.go:\d+(?:\s*\+0x[0-9a-f]+)?|(?:github\.com|golang\.org|go\.uber\.org|google\.golang\.org)/[\w./@~+()*-]+`)

// SanitizeCaddyError reduces an error body from Caddy's adapter to what a
// non-admin may see (T-0935): the message, not Caddy's internals. A panic
// (a goroutine dump) becomes a fixed message; otherwise only the first
// line is kept, Go source references and module paths are cut out, and the
// result is shortened.
func SanitizeCaddyError(body string) string {
	b := strings.TrimSpace(body)
	// The admin API answers {"error": "..."}: read the message.
	var wrapped struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(b), &wrapped) == nil && wrapped.Error != "" {
		b = wrapped.Error
	}
	lower := strings.ToLower(b)
	if strings.Contains(lower, "goroutine ") || strings.Contains(lower, "panic") || strings.Contains(b, "runtime/debug") {
		return "Caddy's Caddyfile adapter failed on this text (an internal error); change the text, or ask an administrator to check the Caddy logs"
	}
	if i := strings.IndexAny(b, "\r\n"); i >= 0 {
		b = b[:i]
	}
	b = goSourceRefRe.ReplaceAllString(b, "…")
	if len(b) > maxSanitizedCaddyError {
		b = b[:maxSanitizedCaddyError] + "…"
	}
	return b
}

// pemToRootCAPool converts PEM certificates to the base64-DER list Caddy's
// tls.root_ca_pool expects (T-0980).
func pemToRootCAPool(src string) []any {
	var out []any
	rest := []byte(src)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, base64.StdEncoding.EncodeToString(b.Bytes))
		}
	}
}

// defaultResponseBufferBytes caps Buffer Full Response when Max Buffer Size
// is 0 (T-0981 review). Caddy streams whatever is past the cap.
const defaultResponseBufferBytes = 16 << 20

// validRouteRegexp reports whether s is a non-empty regexp Caddy can compile.
// An invalid one makes Caddy refuse the whole server config, so the route
// leaves that rule out; the form refuses it on save (T-0981 review).
func validRouteRegexp(s string) bool {
	if s == "" {
		return false
	}
	_, err := regexp.Compile(s)
	return err == nil
}

// RouteRegexpField is a proxy-host field Caddy compiles as a Go regexp.
type RouteRegexpField struct {
	Field, Label, Value string
}

// RouteRegexpFields lists the regexp fields the route builder writes, with
// their form labels, so the form can check them on save (T-0981 review).
func RouteRegexpFields(p *models.ProxyHost) []RouteRegexpField {
	return []RouteRegexpField{
		{"DenyPathRegexp", "Deny Path Regexp", p.DenyPathRegexp},
		{"CompressionExcludeRegexp", "Compression Exclude Regexp", p.CompressionExcludeRegexp},
		{"DenyUserAgentRegexp", "Block User-Agent (Regexp)", p.DenyUserAgentRegexp},
		{"DenyRefererRegexp", "Block Referer (Regexp)", p.DenyRefererRegexp},
		{"BlockQueryParamRegexp", "Block Query String (Regexp)", p.BlockQueryParamRegexp},
		{"BlockUARegexp", "Block User-Agent (Regexp)", p.BlockUARegexp},
		{"BlockRefererRegexp", "Block Referer (Regexp)", p.BlockRefererRegexp},
		{"HealthCheckExpectBody", "Expected body (regexp)", p.HealthCheckExpectBody},
	}
}

// HeaderReplacePatterns returns the search patterns of Header Replace Rules
// text ("Header|regexp|replacement" per line), as the route builder reads it.
func HeaderReplacePatterns(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) == 3 && strings.TrimSpace(parts[0]) != "" && strings.TrimSpace(parts[1]) != "" {
			out = append(out, strings.TrimSpace(parts[1]))
		}
	}
	return out
}

// HeaderReplacePatternError is Caddy's load-time check of a header replace
// search_regexp (caddyhttp/headers, v2.11.9): a pattern with a {placeholder}
// is compiled per request and passes; any other must compile.
func HeaderReplacePatternError(pattern string) error {
	if _, after, ok := strings.Cut(pattern, "{"); ok {
		if i := strings.Index(after, "}"); i > 0 {
			return nil
		}
	}
	_, err := regexp.Compile(pattern)
	return err
}

// URLRewriteRegexps returns the patterns of a host's Regex URL rewrites.
func URLRewriteRegexps(p *models.ProxyHost) []string {
	var out []string
	for _, r := range p.URLRewriteList() {
		if r.Type == "regex" && strings.TrimSpace(r.From) != "" {
			out = append(out, strings.TrimSpace(r.From))
		}
	}
	return out
}

// caddyPrivateRanges is what Caddy's private_ranges shorthand expands to
// (caddy internal/ranges.go, v2.11.9). JSON config has no shorthand.
var caddyPrivateRanges = []string{
	"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.1/8", "fd00::/8", "::1",
}

// TrustedProxyEntries splits a Trusted Proxies value the way the route
// builder does.
func TrustedProxyEntries(s string) []string { return parseCIDRList(s) }

// TrustedProxyEntryOK reports whether reverse_proxy's trusted_proxies accepts
// e: an IP, a CIDR, or the private_ranges shorthand (expanded here).
func TrustedProxyEntryOK(e string) bool {
	if e == "private_ranges" {
		return true
	}
	if strings.Contains(e, "/") {
		_, err := netip.ParsePrefix(e)
		return err == nil
	}
	_, err := netip.ParseAddr(e)
	return err == nil
}

// trustedProxyList is the Trusted Proxies list as Caddy's JSON takes it:
// private_ranges expanded, entries Caddy would refuse left out.
func trustedProxyList(s string) []string {
	var out []string
	for _, e := range parseCIDRList(s) {
		switch {
		case e == "private_ranges":
			out = append(out, caddyPrivateRanges...)
		case TrustedProxyEntryOK(e):
			out = append(out, e)
		}
	}
	return out
}

// caddyLBPolicy maps a stored LB policy onto Caddy's module name: the old
// random_choice spelling is random_choose in Caddy (T-0980).
func caddyLBPolicy(s string) string {
	if s == "random_choice" {
		return "random_choose"
	}
	return s
}

// zstdLevel maps a gzip-style 1-9 level onto Caddy's zstd presets (T-0980).
func zstdLevel(n int) string {
	switch {
	case n <= 3:
		return "fastest"
	case n <= 6:
		return "default"
	case n <= 8:
		return "better"
	}
	return "best"
}

// accessListHandler is the allowlist gate for a non-empty Access List. Entries
// Caddy cannot parse are left out, which only narrows access; a list with no
// usable entry denies everyone rather than dropping the gate (T-1010).
func accessListHandler(raw string) []any {
	ranges, _ := clientIPRanges(raw)
	if len(ranges) > 0 {
		return []any{ipAllowlistSubroute(ranges)}
	}
	if len(parseCIDRList(raw)) == 0 {
		return nil // only separators: same as empty
	}
	return []any{denyAllSubroute()}
}

// denyAllSubroute answers every request 403.
func denyAllSubroute() map[string]any {
	return map[string]any{
		"handler": "subroute",
		"routes": []any{map[string]any{
			"handle":   []any{denyForbidden()},
			"terminal": true,
		}},
	}
}

// trailingSlashEncodedSlashNot (T-1129) is a "not" matcher list that is true
// when the raw request path (the request-target before "?", as the client
// sent it) contains %2F or %2f. {http.request.uri} is the raw request-target;
// path_regexp and the path matcher see the decoded, cleaned path, where the
// encoded slash is already a real one.
func trailingSlashEncodedSlashNot() []any {
	return []any{map[string]any{"vars_regexp": map[string]any{
		"{http.request.uri}": map[string]any{"pattern": `(?i)^[^?]*%2F`},
	}}}
}
