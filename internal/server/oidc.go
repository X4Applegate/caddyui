// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/X4Applegate/caddyui/internal/auth"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Optional OIDC / SSO login (issue #106). CaddyUI can accept sign-ins from an
// external identity provider (Authelia, Authentik, Keycloak, Google, …) in
// addition to local password + TOTP. ID-token verification (JWKS, signature,
// iss/aud/exp, nonce) is delegated to the vetted go-oidc library rather than
// hand-rolled. Local login always remains available.
const (
	settingOIDCEnabled      = "oidc_enabled"
	settingOIDCIssuer       = "oidc_issuer"
	settingOIDCClientID     = "oidc_client_id"
	settingOIDCClientSecret = "oidc_client_secret"
	settingOIDCRedirectURL  = "oidc_redirect_url"
	settingOIDCAutoCreate   = "oidc_auto_create"
	settingOIDCButtonLabel  = "oidc_button_label"

	// v2.65.0 (issue #139): control what an auto-created SSO account may do.
	// Auto-created users were always given the read-only role with no way to
	// change that short of promoting each one by hand under Users.
	//
	// settingOIDCDefaultRole is the role for a new account when no group
	// mapping matches. Empty means "view", which is what every release
	// before this one did.
	settingOIDCDefaultRole = "oidc_default_role"
	// settingOIDCGroupsClaim names the ID-token claim holding the user's
	// groups ("groups", "roles", "wiki_groups", …). Empty disables mapping.
	settingOIDCGroupsClaim = "oidc_groups_claim"
	// settingOIDCRoleMappings maps those group values to CaddyUI roles, one
	// `group|role` rule per line. First match in file order wins.
	settingOIDCRoleMappings = "oidc_role_mappings"

	// settingOIDCAllowedDomains restricts which verified email domains may
	// sign in through SSO, one domain per line or comma-separated. Empty
	// means every identity the provider authenticates is accepted.
	//
	// v2.67.0: this matters most with a *public* provider. With a private
	// IdP, "anyone my IdP authenticates" is your own staff; with Google or
	// similar it is every account in the world, and with auto-create on that
	// is an account on your CaddyUI for anyone who finds the login page.
	settingOIDCAllowedDomains = "oidc_allowed_domains"

	// Issue #158: which signal establishes that the email in an ID token
	// belongs to the person signing in. See oidcVerificationPolicy. Empty is
	// the default, oidcPolicyStrict, and is what every earlier release did.
	settingOIDCVerificationPolicy = "oidc_verification_policy"
	// The claim name and required value for oidcPolicyClaim.
	settingOIDCVerificationClaim = "oidc_verification_claim"
	settingOIDCVerificationValue = "oidc_verification_value"

	oidcStateCookie        = "caddyui_oidc_state"
	oidcNonceCookie        = "caddyui_oidc_nonce"
	oidcDefaultButtonLabel = "Sign in with SSO"
)

type oidcConfig struct {
	Enabled      bool
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AutoCreate   bool
	ButtonLabel  string
	// v2.65.0 (issue #139): role assignment for auto-created accounts.
	DefaultRole  string
	GroupsClaim  string
	RoleMappings []oidcRoleMapping
	// AllowedDomains is the set of verified email domains permitted to sign
	// in. Empty means no restriction. v2.67.0.
	AllowedDomains []string
	// Policy decides what counts as a verified email. Issue #158.
	Policy oidcVerificationPolicy
}

// parseOIDCAllowedDomains reads the domain list. Entries are lowercased and a
// leading "@" is tolerated, because writing "@example.com" is the obvious
// mistake to make. Blank lines and `#` comments are skipped.
func parseOIDCAllowedDomains(raw string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ','
	}) {
		d := strings.ToLower(strings.TrimSpace(f))
		d = strings.TrimPrefix(d, "@")
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		out = append(out, d)
	}
	return out
}

// emailDomainAllowed reports whether this verified address may sign in.
//
// The list gates SSO sign-in *entirely*, not just account creation. An
// administrator who writes "only example.com" means it, and the alternative —
// gating creation alone — would leave an existing outside account able to sign
// in through a provider the admin believes is restricted. Local password
// login is unaffected, so nobody is locked out of the product by this.
//
// Matching is on the exact domain after "@". Subdomains are not implied:
// listing example.com does not admit user@mail.example.com, which has to be
// listed separately.
func (c oidcConfig) emailDomainAllowed(email string) bool {
	if len(c.AllowedDomains) == 0 {
		return true
	}
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return false
	}
	domain := strings.ToLower(email[at+1:])
	for _, d := range c.AllowedDomains {
		if domain == d {
			return true
		}
	}
	return false
}

// oidcRoleMapping grants a CaddyUI role to members of one IdP group.
type oidcRoleMapping struct {
	Group string
	Role  string
}

// validOIDCRole reports whether role is one CaddyUI recognises. Anything else
// is ignored rather than stored, so a typo in the mapping list cannot hand out
// an unintended level of access — or silently create an account with a role
// no permission check understands.
func validOIDCRole(role string) bool {
	switch role {
	case models.RoleAdmin, models.RoleUser, models.RoleView:
		return true
	}
	return false
}

// parseOIDCRoleMappings reads `group|role` rules, one per line. Blank lines
// and `#` comments are skipped, as is any rule naming a role CaddyUI does not
// have. Order is preserved: the first rule matching any of the user's groups
// decides, so the most privileged mappings belong at the top.
func parseOIDCRoleMappings(raw string) []oidcRoleMapping {
	var out []oidcRoleMapping
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		group := strings.TrimSpace(parts[0])
		role := strings.ToLower(strings.TrimSpace(parts[1]))
		if group == "" || !validOIDCRole(role) {
			continue
		}
		out = append(out, oidcRoleMapping{Group: group, Role: role})
	}
	return out
}

// invalidOIDCRoleMappingLines describes every line of a group→role list that
// parseOIDCRoleMappings would discard, so the operator is told at save time
// rather than finding out when someone signs in on the wrong role.
// v2.65.0 (issue #139).
func invalidOIDCRoleMappingLines(raw string) []string {
	var bad []string
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			bad = append(bad, fmt.Sprintf("line %d (%q) has no `|` separating the group from the role", n, line))
			continue
		}
		group := strings.TrimSpace(parts[0])
		role := strings.ToLower(strings.TrimSpace(parts[1]))
		switch {
		case group == "":
			bad = append(bad, fmt.Sprintf("line %d (%q) has no group name", n, line))
		case role == "":
			bad = append(bad, fmt.Sprintf("line %d (%q) has no role", n, line))
		case !validOIDCRole(role):
			bad = append(bad, fmt.Sprintf("line %d names the role %q, which does not exist", n, role))
		}
	}
	return bad
}

// roleForGroups returns the role to give a user with these IdP groups, and
// whether a mapping actually matched. Group comparison is case-insensitive;
// IdPs are inconsistent about casing and a near-miss would silently downgrade
// someone to the default role.
func (c oidcConfig) roleForGroups(groups []string) (string, bool) {
	for _, m := range c.RoleMappings {
		for _, g := range groups {
			if strings.EqualFold(strings.TrimSpace(g), m.Group) {
				return m.Role, true
			}
		}
	}
	return "", false
}

// defaultRole is the role for a new account when no mapping matched.
func (c oidcConfig) defaultRole() string {
	if validOIDCRole(c.DefaultRole) {
		return c.DefaultRole
	}
	return models.RoleView
}

func (s *Server) oidcConfig() oidcConfig {
	get := func(k string) string { return strings.TrimSpace(mustGetSetting(s.DB, k)) }
	label := get(settingOIDCButtonLabel)
	if label == "" {
		label = oidcDefaultButtonLabel
	}
	return oidcConfig{
		Enabled:        mustGetSetting(s.DB, settingOIDCEnabled) == "1",
		Issuer:         get(settingOIDCIssuer),
		ClientID:       get(settingOIDCClientID),
		ClientSecret:   strings.TrimSpace(mustGetSetting(s.DB, settingOIDCClientSecret)),
		RedirectURL:    get(settingOIDCRedirectURL),
		AutoCreate:     mustGetSetting(s.DB, settingOIDCAutoCreate) == "1",
		ButtonLabel:    label,
		DefaultRole:    strings.ToLower(get(settingOIDCDefaultRole)),
		GroupsClaim:    get(settingOIDCGroupsClaim),
		RoleMappings:   parseOIDCRoleMappings(mustGetSetting(s.DB, settingOIDCRoleMappings)),
		AllowedDomains: parseOIDCAllowedDomains(mustGetSetting(s.DB, settingOIDCAllowedDomains)),
		Policy: parseOIDCVerificationPolicy(
			mustGetSetting(s.DB, settingOIDCVerificationPolicy),
			mustGetSetting(s.DB, settingOIDCVerificationClaim),
			mustGetSetting(s.DB, settingOIDCVerificationValue)),
	}
}

// ready reports whether SSO is enabled and has the minimum configuration to run.
func (c oidcConfig) ready() bool {
	return c.Enabled && c.Issuer != "" && c.ClientID != "" && c.ClientSecret != "" && c.RedirectURL != ""
}

// oidcStringValues normalises a claim value into a list of strings.
//
// v2.65.0 (issue #139): IdPs disagree about how to express group membership.
// Most send a JSON array of strings, some send a single string, and a few
// send a space- or comma-separated string in one field. Anything else — an
// array of objects, a number — yields no groups rather than an error, so an
// unexpected claim shape simply means "no mapping matched" and the user still
// signs in on the default role.
func oidcStringValues(v any) []string {
	switch t := v.(type) {
	case []any:
		var out []string
		for _, item := range t {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	case []string:
		return t
	case string:
		var out []string
		for _, s := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' }) {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// oidcIdentityClaimTypes lists the ID-token claims the callback decodes into
// typed fields, with the JSON type each must have. A claim of any other type
// fails the decode and so the sign-in.
//
// Issue #158: that failure used to redirect to the generic "Single sign-on
// failed" page with nothing in the log, so an administrator could not tell a
// malformed claim (an IdP emitting email_verified as the string "true", say)
// from any other problem. The type rules themselves are unchanged and stay
// strict: a string "true" is still refused, it is now just named in the log.
var oidcIdentityClaimTypes = []oidcClaimType{
	{"email", "string"},
	{"email_verified", "boolean"},
	{"name", "string"},
}

// oidcLenientClaimTypes is the same for the non-default verification
// policies, which read email_verified as raw JSON instead (issue #158).
var oidcLenientClaimTypes = []oidcClaimType{
	{"email", "string"},
	{"name", "string"},
}

type oidcClaimType struct{ name, want string }

// oidcJSONType names the JSON type of one raw claim value without looking at
// more of it than the first byte.
func oidcJSONType(raw json.RawMessage) string {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return "empty value"
	}
	switch b[0] {
	case '"':
		return "string"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	case '{':
		return "object"
	case '[':
		return "array"
	}
	return "number"
}

// describeOIDCClaimsDecodeFailure explains, for the server log, why the ID
// token's claims could not be decoded. It names the offending claim and the
// JSON type it arrived as, and never includes a claim value or any part of
// the token: the log is read by more people than the token was issued to.
func describeOIDCClaimsDecodeFailure(payload []byte, err error, types []oidcClaimType) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &fields) != nil {
		return "the claims are not a JSON object"
	}
	var problems []string
	for _, c := range types {
		raw, ok := fields[c.name]
		if !ok {
			continue
		}
		// null decodes as the zero value, so it is never the cause here.
		if got := oidcJSONType(raw); got != c.want && got != "null" {
			p := fmt.Sprintf("claim %q is a JSON %s, but CaddyUI requires a JSON %s", c.name, got, c.want)
			if c.want == "boolean" {
				p += " (a string such as \"true\" is not accepted; the provider must send true or false unquoted, or an administrator can name the claim under the claim verification policy)"
			}
			problems = append(problems, p)
		}
	}
	if len(problems) > 0 {
		return strings.Join(problems, "; ")
	}
	// Not one of the claims above. The decoder's type error carries the field
	// name and the Go type; its message can carry a numeric literal, so build
	// the line from the fields rather than printing it.
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return fmt.Sprintf("claim %q has an unexpected JSON type (expected %s)", te.Field, te.Type)
	}
	return fmt.Sprintf("decoder error of type %T", err)
}

// oidcClaimPresence records whether a claim occurred in the ID token and
// whether any occurrence was non-null. It is decoded by encoding/json itself,
// so it sees exactly the keys the sign-in decision sees: matched
// case-insensitively, every duplicate included ("email_verified" and
// "Email_Verified" are the same claim to the decoder, last value winning).
type oidcClaimPresence struct{ seen, nonNull bool }

func (p *oidcClaimPresence) UnmarshalJSON(b []byte) error {
	p.seen = true
	if string(bytes.TrimSpace(b)) != "null" {
		p.nonNull = true
	}
	return nil
}

// oidcEmailRejectionReason says which half of the email requirement an ID
// token failed: whether a claim was absent, null, empty or false. payload is
// the token's raw claim set; email and verified are the values the sign-in
// decision was made on, so the explanation can never contradict it.
// Issue #158: a provider that simply never sends email_verified (Microsoft
// Entra ID, for one) used to log the same line as one that sent false.
func oidcEmailRejectionReason(payload []byte, email string, verified bool) string {
	var present struct {
		Email         oidcClaimPresence `json:"email"`
		EmailVerified oidcClaimPresence `json:"email_verified"`
	}
	_ = json.Unmarshal(payload, &present)
	var reasons []string
	if email == "" {
		switch {
		case !present.Email.seen:
			reasons = append(reasons, "the ID token has no email claim")
		case !present.Email.nonNull:
			reasons = append(reasons, "the email claim is null")
		default:
			reasons = append(reasons, "the email claim is empty")
		}
	}
	if !verified {
		switch {
		case !present.EmailVerified.seen:
			reasons = append(reasons, "the ID token has no email_verified claim")
		case !present.EmailVerified.nonNull:
			reasons = append(reasons, "email_verified is null")
		default:
			// The claims decoded, so a non-null email_verified was a JSON
			// boolean, and the decision says it ended up false.
			reasons = append(reasons, "email_verified is false")
		}
	}
	if len(reasons) == 0 {
		return "email_verified did not decode to boolean true"
	}
	return strings.Join(reasons, "; ")
}

// oidcProviderCache memoises the discovery document per issuer so each login
// doesn't re-fetch /.well-known/openid-configuration.
var oidcProviderCache sync.Map // issuer -> *oidc.Provider

func oidcProviderFor(ctx context.Context, issuer string) (*oidc.Provider, error) {
	if v, ok := oidcProviderCache.Load(issuer); ok {
		return v.(*oidc.Provider), nil
	}
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	oidcProviderCache.Store(issuer, p)
	return p, nil
}

func (s *Server) oidcClients(ctx context.Context, cfg oidcConfig) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	provider, err := oidcProviderFor(ctx, cfg.Issuer)
	if err != nil {
		return nil, nil, err
	}
	oauth2Cfg := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
	return oauth2Cfg, verifier, nil
}

// ssoProviderLabel turns an issuer URL into something short enough for a
// badge: https://accounts.google.com -> "Google", https://sso.example.com ->
// "Example". The full issuer is shown alongside it wherever this appears, so
// a wrong guess is never the only thing on screen. v2.68.0.
func ssoProviderLabel(issuer string) string {
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil || u.Host == "" {
		return "SSO"
	}
	host := strings.ToLower(u.Hostname())
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return "SSO"
	}
	// The registrable label, i.e. the one before the public suffix. Good
	// enough for a badge on the common cases; co.uk and friends just yield
	// the next label along, which is still recognisable.
	name := parts[len(parts)-2]
	if name == "" {
		return "SSO"
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

func oidcRandom() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func oidcSecure(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func setOIDCFlowCookie(w http.ResponseWriter, r *http.Request, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: 600,
		HttpOnly: true, Secure: oidcSecure(r), SameSite: http.SameSiteLaxMode,
	})
}

func clearOIDCFlowCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: oidcSecure(r), SameSite: http.SameSiteLaxMode,
	})
}

// getOIDCLogin starts the auth-code flow: mint state + nonce, stash them in
// short-lived cookies, and redirect to the provider.
func (s *Server) getOIDCLogin(w http.ResponseWriter, r *http.Request) {
	cfg := s.oidcConfig()
	if !cfg.ready() {
		log.Printf("oidc: sign-in requested but SSO is disabled or not fully configured")
		http.Redirect(w, r, "/login?error=sso", http.StatusSeeOther)
		return
	}
	oauth2Cfg, _, err := s.oidcClients(r.Context(), cfg)
	if err != nil {
		log.Printf("oidc: provider init: %v", err)
		http.Redirect(w, r, "/login?error=sso", http.StatusSeeOther)
		return
	}
	state, nonce := oidcRandom(), oidcRandom()
	setOIDCFlowCookie(w, r, oidcStateCookie, state)
	setOIDCFlowCookie(w, r, oidcNonceCookie, nonce)
	http.Redirect(w, r, oauth2Cfg.AuthCodeURL(state, oidc.Nonce(nonce)), http.StatusSeeOther)
}

// getOIDCCallback completes the flow: verify state, exchange the code, verify
// the ID token + nonce, then map the identity to a CaddyUI user and sign in.
func (s *Server) getOIDCCallback(w http.ResponseWriter, r *http.Request) {
	cfg := s.oidcConfig()
	if !cfg.ready() {
		log.Printf("oidc: callback received but SSO is disabled or not fully configured")
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// Issue #158: every line below names the verification policy in effect,
	// so a refusal can be read without cross-checking the settings.
	pol := cfg.Policy
	logf := func(format string, args ...any) {
		log.Printf(format+" [%s]", append(args, pol.logLabel())...)
	}
	// One-time flow cookies — clear them regardless of outcome.
	stateCookie, _ := r.Cookie(oidcStateCookie)
	nonceCookie, _ := r.Cookie(oidcNonceCookie)
	clearOIDCFlowCookie(w, r, oidcStateCookie)
	clearOIDCFlowCookie(w, r, oidcNonceCookie)

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		// %q, not %s: the parameter is attacker-controlled (anyone can
		// request the callback URL) and a raw newline would forge a log line.
		logf("oidc: provider returned error: %q", errParam)
		http.Redirect(w, r, "/login?error=sso_denied", http.StatusSeeOther)
		return
	}
	if stateCookie == nil || stateCookie.Value == "" || r.URL.Query().Get("state") != stateCookie.Value {
		// Neither value is logged: the state is a CSRF token for this flow.
		logf("oidc: rejecting callback: state missing or does not match the flow cookie (cookie present=%v)", stateCookie != nil && stateCookie.Value != "")
		http.Redirect(w, r, "/login?error=sso_state", http.StatusSeeOther)
		return
	}

	ctx := r.Context()
	oauth2Cfg, verifier, err := s.oidcClients(ctx, cfg)
	if err != nil {
		logf("oidc: provider init: %v", err)
		http.Redirect(w, r, "/login?error=sso", http.StatusSeeOther)
		return
	}
	token, err := oauth2Cfg.Exchange(ctx, r.URL.Query().Get("code"))
	if err != nil {
		logf("oidc: token exchange: %v", err)
		http.Redirect(w, r, "/login?error=sso", http.StatusSeeOther)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		logf("oidc: token response from the provider carried no id_token")
		http.Redirect(w, r, "/login?error=sso", http.StatusSeeOther)
		return
	}
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		logf("oidc: id token verify: %v", err)
		http.Redirect(w, r, "/login?error=sso", http.StatusSeeOther)
		return
	}
	if nonceCookie == nil || nonceCookie.Value == "" || idToken.Nonce != nonceCookie.Value {
		logf("oidc: rejecting sign-in: ID token nonce does not match the flow cookie (cookie present=%v)", nonceCookie != nil && nonceCookie.Value != "")
		http.Redirect(w, r, "/login?error=sso_nonce", http.StatusSeeOther)
		return
	}

	// The issuer the token was verified against: go-oidc has checked the
	// token's iss equals it. Used rather than idToken.Issuer because go-oidc
	// accepts Google's scheme-less "accounts.google.com" as an alias, and a
	// link must not depend on which spelling one token happened to carry.
	id, ok := decodeOIDCIdentity(idToken, cfg.Issuer, pol, logf)
	if !ok {
		http.Redirect(w, r, "/login?error=sso", http.StatusSeeOther)
		return
	}
	// v2.65.0 (issue #139): the groups claim is read separately and
	// defensively — its name is operator-configured and its shape varies by
	// IdP, so it must not be able to fail the whole sign-in.
	var groups []string
	if cfg.GroupsClaim != "" {
		var all map[string]any
		if err := idToken.Claims(&all); err == nil {
			groups = oidcStringValues(all[cfg.GroupsClaim])
		}
	}

	// The verification gate. Under the strict and claim policies it stands
	// in front of everything, exactly as the email_verified check always
	// has: an unverified (or missing) email must not be trusted to match or
	// create an account — it would allow impersonation on IdPs that let a
	// user set an arbitrary address. The existing-accounts policy defers
	// the decision to resolveOIDCAccount, which allows it only for an
	// account that already exists, is not an administrator's and is not
	// linked to another identity.
	switch {
	case pol.Mode == oidcPolicyStrict && (id.Email == "" || !id.EmailVerified):
		logf("oidc: rejecting sign-in: email empty or unverified (%q verified=%v): %s; every SSO sign-in, including existing accounts, needs a non-empty email and email_verified=true",
			id.Email, id.EmailVerified, oidcEmailRejectionReason(id.payload, id.Email, id.EmailVerified))
		http.Redirect(w, r, "/login?error=sso_email", http.StatusSeeOther)
		return
	case id.Email == "":
		logf("oidc: rejecting sign-in: %s; every SSO sign-in needs a non-empty email", oidcEmailRejectionReason(id.payload, "", true))
		http.Redirect(w, r, "/login?error=sso_email", http.StatusSeeOther)
		return
	case pol.Mode == oidcPolicyClaim && !id.Verified:
		logf("oidc: rejecting sign-in: email %q is not verified: %s", id.Email, id.Reason)
		http.Redirect(w, r, "/login?error=sso_email", http.StatusSeeOther)
		return
	case !oidcEmailIsPlainASCII(id.Email):
		// Issue #158: accounts are matched by exact address. Anything but
		// printable ASCII can only reach an account through the database's
		// or Go's case and accent folding (admin@exämple.com and ADMİN@…
		// are admin@example.com to MariaDB's collation, and İ lowercases to
		// i in Go), so it is refused outright rather than compared.
		logf("oidc: rejecting sign-in: the email %q contains characters other than printable ASCII; single sign-on accepts only plain ASCII addresses, so a look-alike address can never be taken for an account's", id.Email)
		http.Redirect(w, r, "/login?error=sso_email", http.StatusSeeOther)
		return
	}
	// v2.67.0: the allowed-domain policy, checked before the account lookup
	// so it governs existing users as well as auto-created ones. Gating only
	// creation would let an account from outside the listed domains keep
	// signing in through a provider the administrator believes is restricted.
	// Issue #158: it applies to linked accounts too, on the email the
	// provider reports now.
	if !cfg.emailDomainAllowed(id.Email) {
		logf("oidc: rejecting sign-in for %q: domain not in the allowed list %q", id.Email, cfg.AllowedDomains)
		http.Redirect(w, r, "/login?error=sso_domain", http.StatusSeeOther)
		return
	}

	u, link, errCode := s.resolveOIDCAccount(r, cfg, id, groups, logf)
	if u == nil {
		http.Redirect(w, r, "/login?error="+errCode, http.StatusSeeOther)
		return
	}

	// v2.68.0: record that the provider asserted this identity, and which
	// provider it was, so the Users page can show how each account signs in.
	// Written here rather than after the session is issued because this is
	// the point the identity provider has authenticated them — a local
	// second factor may still follow, and that is a separate gate.
	if err := models.RecordSSOLogin(s.DB, u.ID, cfg.Issuer); err != nil {
		// Never fail a sign-in over bookkeeping.
		logf("oidc: recording SSO login for %q: %v", u.Email, err)
	}

	// Honour a user's local TOTP as a second factor even over SSO — otherwise
	// enabling SSO would silently downgrade every TOTP-protected account. Route
	// through the same pending-TOTP challenge that local login uses.
	if u.TOTPEnabled && u.TOTPSecret != "" {
		tok := oidcRandom()
		s.pendingTOTP.Store(tok, u.ID)
		// Issue #158: a first-time link waits for the second factor. Linking
		// before it would let someone who fails the code still tie the
		// account to their identity, locking the owner's own SSO out.
		//
		// The link is also bound to this browser. The /login/totp?t= link
		// is just a URL: someone who signed in through SSO with another
		// person's address could otherwise send it to that person, who
		// would enter their own code and link their account to the sender's
		// identity. The code is only accepted for linking from the browser
		// holding this cookie (oidcPendingLink.boundTo).
		if link != nil {
			link.binder = oidcRandom()
			s.pendingSSOLink.Store(tok, link)
			setOIDCLinkCookie(w, r, link.binder)
		}
		go func() {
			time.Sleep(5 * time.Minute)
			s.pendingTOTP.Delete(tok)
			s.pendingSSOLink.Delete(tok)
		}()
		http.Redirect(w, r, "/login/totp?t="+tok, http.StatusSeeOther)
		return
	}

	if link != nil {
		if err := s.completeOIDCLink(r, link); err != nil {
			http.Redirect(w, r, "/login?error="+oidcLinkErrorCode(err), http.StatusSeeOther)
			return
		}
	}

	tok, exp, err := auth.CreateSessionWithTTL(s.DB, u.ID, s.sessionTTL())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	auth.SetSessionCookie(w, r, tok, exp)
	_ = models.LogActivity(s.DB, 0, u.Email, "login_success_sso", "ip:"+clientIPFromRequest(r), r.UserAgent(), true)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// oidcIdentity is what one verified ID token says about the person signing
// in, and what the verification policy made of it. Issue #158.
type oidcIdentity struct {
	models.SSOIdentity
	Email string // trimmed, ASCII letters lowercased; "" if absent
	Name  string
	// EmailVerified is true only when email_verified is the JSON boolean true.
	EmailVerified bool
	// Verified is the policy's verdict on the email: may it match or create
	// an account? Under oidcPolicyClaim it is the claim's verdict; otherwise
	// it is EmailVerified. The existing-accounts policy's extra trust is not
	// folded in here: it applies to existing accounts only, so it is decided
	// in resolveOIDCAccount where the account is known.
	Verified bool
	Reason   string // why not Verified, for the log
	payload  json.RawMessage
}

// oidcProtectedClaims are the claims a sign-in decision reads by name:
// go-oidc's (iss, sub, aud, exp, iat, nbf, nonce, azp, at_hash) and
// CaddyUI's own. See oidcClaimKeyProblem.
var oidcProtectedClaims = []string{
	"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp", "at_hash",
	"email", "email_verified", "name", "oid", "tid",
}

// oidcClaimKeyProblem returns why the claim set is refused, or "".
//
// Issue #158: go-oidc decodes the ID token with encoding/json, which matches
// object keys to struct fields case-insensitively, folding Unicode as well
// ("SUB", "Sub" and "ſub", with U+017F, all fill the sub field), and lets a
// later duplicate overwrite an earlier one. A token carrying both "email"
// and "EMAIL", or "email_verified": true then "Email_Verified": false, can
// therefore be read differently by two decoders, or let a claim the
// provider maps from user-controlled data stand in for a standard one. So
// any key that case-folds to one of the protected names without being that
// exact name, and any protected name that occurs twice, refuses the token.
// extra adds names (the claim policy's claim).
func oidcClaimKeyProblem(payload []byte, extra ...string) string {
	protected := map[string]bool{}
	for _, p := range append(append([]string(nil), oidcProtectedClaims...), extra...) {
		if p != "" {
			protected[p] = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "the claims are not a JSON object"
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return "the claims are not valid JSON"
		}
		key, _ := t.(string)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return "the claims are not valid JSON"
		}
		for p := range protected {
			if !strings.EqualFold(key, p) {
				continue
			}
			if key != p {
				return fmt.Sprintf("the claim %q differs from the claim %q only by letter case (or a Unicode case variant), so a JSON decoder could read it as %q", key, p, p)
			}
			if seen[p] {
				return fmt.Sprintf("the claim %q appears more than once", p)
			}
			seen[p] = true
		}
	}
	return ""
}

// oidcDecodeClaim decodes one claim, looked up by its exact name, into dst.
// An absent or null claim leaves dst unchanged, as a struct decode would.
func oidcDecodeClaim(all map[string]json.RawMessage, name string, dst any) error {
	raw, ok := all[name]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			te.Field = name
		}
		return err
	}
	return nil
}

// oidcNormalizeEmail trims ASCII white space and lowercases ASCII letters
// only. strings.ToLower is deliberately not used: it maps U+0130 (İ) to i
// and the Kelvin sign to k, turning a different address into an existing
// account's. Anything non-ASCII is left as it is, and refused by
// oidcEmailIsPlainASCII.
func oidcNormalizeEmail(raw string) string {
	b := []byte(strings.Trim(raw, " \t\r\n"))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// oidcEmailIsPlainASCII reports whether every byte is printable ASCII other
// than the space. Issue #158.
func oidcEmailIsPlainASCII(email string) bool {
	for i := 0; i < len(email); i++ {
		if c := email[i]; c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// decodeOIDCIdentity reads the identity claims, each by its exact name. On a
// malformed claim set it logs why and returns false.
func decodeOIDCIdentity(idToken *oidc.IDToken, issuer string, pol oidcVerificationPolicy, logf func(string, ...any)) (*oidcIdentity, bool) {
	var payload json.RawMessage
	_ = idToken.Claims(&payload)
	id := &oidcIdentity{payload: payload}
	id.Issuer = issuer

	var extra []string
	if pol.Mode == oidcPolicyClaim {
		extra = append(extra, pol.Claim)
	}
	if why := oidcClaimKeyProblem(payload, extra...); why != "" {
		logf("oidc: rejecting sign-in: ID token claims are ambiguous: %s", why)
		return nil, false
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(payload, &all); err != nil {
		logf("oidc: rejecting sign-in: ID token claims could not be decoded: the claims are not a JSON object")
		return nil, false
	}

	var sub, email, name string
	var err error
	for _, c := range []struct {
		name string
		dst  *string
	}{{"sub", &sub}, {"email", &email}, {"name", &name}} {
		if err = oidcDecodeClaim(all, c.name, c.dst); err != nil {
			break
		}
	}
	if err == nil && pol.Mode == oidcPolicyStrict {
		// The typed decode every release before issue #158 did, kept for
		// the strict policy: email_verified of any type but a JSON boolean,
		// such as the string "true", fails the sign-in outright.
		err = oidcDecodeClaim(all, "email_verified", &id.EmailVerified)
	}
	if err != nil {
		// Issue #158 (v2.68.16): say which claim was malformed.
		types := oidcIdentityClaimTypes
		if pol.Mode != oidcPolicyStrict {
			types = oidcLenientClaimTypes
		}
		logf("oidc: rejecting sign-in: ID token claims could not be decoded: %s", describeOIDCClaimsDecodeFailure(payload, err, append(types, oidcClaimType{"sub", "string"})))
		return nil, false
	}
	if sub != idToken.Subject {
		// Unreachable once oidcClaimKeyProblem has passed; kept so the two
		// decoders can never disagree about who this is.
		logf("oidc: rejecting sign-in: the subject read by exact name (%q) differs from the one the token library read (%q)", sub, idToken.Subject)
		return nil, false
	}
	id.Subject, id.Name = sub, name
	id.Email = oidcNormalizeEmail(email)
	if pol.Mode != oidcPolicyStrict {
		// The other policies read email_verified leniently: a malformed one
		// counts as "not verified" rather than failing the sign-in — under
		// the claim policy it may be the very claim the administrator chose
		// because it arrives as a string.
		raw := all["email_verified"]
		id.EmailVerified = string(bytes.TrimSpace(raw)) == "true"
		if !id.EmailVerified {
			id.Reason = oidcEmailVerifiedReason(raw)
		}
	}

	id.OID = oidcStringClaim(all["oid"])
	id.TID = oidcStringClaim(all["tid"])

	switch pol.Mode {
	case oidcPolicyClaim:
		id.Verified, id.Reason = pol.claimVerified(all)
	default:
		id.Verified = id.EmailVerified
	}
	return id, true
}

// The cookie that binds a first-time link waiting for the second factor to
// the browser that completed single sign-on. Issue #158.
//
// Over HTTPS it carries the __Host- prefix, which browsers only accept from
// a secure origin, with Path=/ and no Domain: a sibling subdomain, or a
// plain-HTTP response injected on the way, cannot set or overwrite it.
// Plain-HTTP installs cannot use the prefix and keep the unprefixed name,
// limited to the TOTP page.
const (
	oidcLinkCookie       = "caddyui_sso_link"
	oidcLinkCookieSecure = "__Host-caddyui_sso_link"
)

// oidcLinkCookieNameAndPath is the cookie's name and path for r. The setter
// and boundTo both use it, so they always agree on which cookie counts.
func oidcLinkCookieNameAndPath(r *http.Request) (string, string) {
	if oidcSecure(r) {
		return oidcLinkCookieSecure, "/"
	}
	return oidcLinkCookie, "/login/totp"
}

func setOIDCLinkCookie(w http.ResponseWriter, r *http.Request, value string) {
	name, path := oidcLinkCookieNameAndPath(r)
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: 300,
		HttpOnly: true, Secure: oidcSecure(r), SameSite: http.SameSiteLaxMode,
	})
}

func clearOIDCLinkCookie(w http.ResponseWriter, r *http.Request) {
	name, path := oidcLinkCookieNameAndPath(r)
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: path, MaxAge: -1,
		HttpOnly: true, Secure: oidcSecure(r), SameSite: http.SameSiteLaxMode,
	})
}

// oidcPendingLink is a first-time link waiting for the sign-in to finish.
type oidcPendingLink struct {
	UserID   int64
	Email    string
	Identity models.SSOIdentity
	// How the account was matched: a sentence for the log, and the
	// models.SSOLinkHow* code stored with the link.
	How     string
	HowCode string
	Policy  oidcVerificationPolicy
	// binder is the link cookie's value when the link waits for TOTP.
	binder string
}

// boundTo reports whether r comes from the browser this pending link was
// handed to.
func (l *oidcPendingLink) boundTo(r *http.Request) bool {
	name, _ := oidcLinkCookieNameAndPath(r)
	c, err := r.Cookie(name)
	return err == nil && l.binder != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(l.binder)) == 1
}

// errSSOLinkAdmin refuses a link from an unverified email to an account
// that has become an administrator's since the sign-in started. The same
// error as the database-level guard in models.LinkUserSSO.
var errSSOLinkAdmin = models.ErrSSOLinkAdmin

// resolveOIDCAccount maps an identity to the account it signs in as.
//
//  1. An account linked to this identity (issuer + subject) is that account,
//     whatever email the provider reports now.
//  2. Otherwise the email is looked up, exactly (byte for byte). An account
//     that only matches under the database's case or accent folding is
//     refused. An account linked to any other identity is refused: a
//     different subject presenting a linked account's email is the takeover
//     the link exists to stop. An unlinked account is matched if the policy
//     trusts the email, and is linked to this identity. The existing-
//     accounts policy's trust in an unverified email never extends to an
//     administrator's account.
//  3. Otherwise, with auto-create on and a verified email, an account is
//     created and linked.
//
// It returns the account and the link to make once the sign-in completes
// (nil if none), or a nil account and the login error code.
func (s *Server) resolveOIDCAccount(r *http.Request, cfg oidcConfig, id *oidcIdentity, groups []string, logf func(string, ...any)) (*models.User, *oidcPendingLink, string) {
	pol := cfg.Policy
	key := models.SSOLinkKey(id.Issuer, id.Subject)

	if u, err := models.GetUserBySSOLink(s.DB, key); err == nil {
		if u.Email != id.Email {
			logf("oidc: %q signed in as its linked identity (subject %q); the provider now reports the email %q", u.Email, id.Subject, id.Email)
		}
		return u, nil, ""
	} else if !errors.Is(err, sql.ErrNoRows) {
		logf("oidc: looking up the account linked to subject %q: %v", id.Subject, err)
		return nil, nil, "sso"
	}

	u, err := models.GetUserByExactEmail(s.DB, id.Email)
	switch {
	case errors.Is(err, models.ErrEmailOnlyFoldMatch):
		logf("oidc: rejecting sign-in for %q: an account's stored email equals it only under the database's case or accent folding, not exactly, so it is not that account", id.Email)
		_ = models.LogActivity(s.DB, 0, activitySystemActor, "login_fail_sso", id.Email,
			"single sign-on email matches an account only under case or accent folding; refused", false)
		return nil, nil, "sso"
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		// A real DB failure must not be mistaken for "no such user" (which
		// would wrongly deny — or, with auto-create on, try to provision).
		logf("oidc: lookup %q: %v", id.Email, err)
		return nil, nil, "sso"
	}
	if u != nil {
		if u.SSOLinked() {
			detail := "single sign-on identity does not match the identity linked to this account"
			hint := "if the person's identity really changed, an administrator can unlink the account under Users"
			if u.SSOLinkIssuer != id.Issuer {
				// Every account linked before an issuer change fails this
				// way, so say so rather than leave it to look like one
				// account's problem.
				detail += "; the account is linked at another issuer (" + u.SSOLinkIssuer + ")"
				hint = "the account was linked at a different issuer, so the configured issuer has changed since: every account linked to the old issuer is refused until an administrator unlinks it under Users"
			}
			logf("oidc: rejecting sign-in for %q: the account is linked to a different identity (subject %q at %q) and this token is subject %q at %q; %s",
				u.Email, u.SSOLinkSubject, u.SSOLinkIssuer, id.Subject, id.Issuer, hint)
			_ = models.LogActivity(s.DB, 0, u.Email, "login_fail_sso", "ip:"+clientIPFromRequest(r), detail, false)
			return nil, nil, "sso_linked"
		}
		how, howCode := "", ""
		switch {
		case id.Verified && pol.Mode == oidcPolicyClaim:
			how, howCode = "email verified by the configured claim", models.SSOLinkHowClaim
		case id.Verified:
			how, howCode = "verified email", models.SSOLinkHowVerifiedEmail
		case pol.Mode == oidcPolicyExisting:
			if isAdminUser(u) {
				// Issue #158 review: the existing-accounts policy rests on
				// the provider's word that this person owns the address.
				// For an administrator — including a pending administrator
				// invitation, which is an account with that role — the cost
				// of that word being wrong is the whole installation, so
				// the trust stops short of administrator accounts.
				logf("oidc: rejecting sign-in for %q: the provider did not verify the email (%s), and an administrator account is never matched by an unverified email, even under this policy; administrators keep signing in with their password",
					u.Email, id.Reason)
				_ = models.LogActivity(s.DB, 0, u.Email, "login_fail_sso", "ip:"+clientIPFromRequest(r),
					"single sign-on with an unverified email refused for an administrator account", false)
				return nil, nil, "sso_email"
			}
			how, howCode = "unverified email trusted for an existing account ("+id.Reason+")", models.SSOLinkHowExistingTrust
		default:
			// Unreachable: the gate in the callback refused this already.
			logf("oidc: rejecting sign-in for %q: email is not verified", id.Email)
			return nil, nil, "sso_email"
		}
		if key == "" {
			if !id.Verified {
				logf("oidc: rejecting sign-in for %q: the ID token has no sub claim, and an unverified email may only sign in by linking the account to one", id.Email)
				return nil, nil, "sso_email"
			}
			// What every release before issue #158 did. OIDC requires sub,
			// so this is a non-conforming provider; such a sign-in can never
			// match a linked account.
			logf("oidc: %q signed in by verified email without being linked: the ID token has no sub claim", u.Email)
			return u, nil, ""
		}
		return u, &oidcPendingLink{UserID: u.ID, Email: u.Email, Identity: id.SSOIdentity, How: how, HowCode: howCode, Policy: pol}, ""
	}

	if !cfg.AutoCreate {
		logf("oidc: no CaddyUI account for %q and auto-create is off", id.Email)
		return nil, nil, "sso_nouser"
	}
	if !id.Verified {
		// Only the existing-accounts policy gets here. Its trust in an
		// unverified email stops at accounts an administrator already made.
		logf("oidc: rejecting sign-in: no CaddyUI account for %q, and creating one needs email_verified=true even under this policy: %s", id.Email, id.Reason)
		return nil, nil, "sso_email"
	}
	name := strings.TrimSpace(id.Name)
	if name == "" {
		name = id.Email
	}
	// v2.65.0 (issue #139): the role comes from a group mapping when one
	// matches, otherwise the configured default (still "view" unless an
	// admin changed it). The password is an unusable random non-bcrypt
	// string, so the account cannot be used to password-log-in.
	role := cfg.defaultRole()
	if mapped, ok := cfg.roleForGroups(groups); ok {
		role = mapped
	}
	logf("oidc: creating account for %q with role %q (groups=%q)", id.Email, role, groups)
	if _, cerr := models.CreateUser(s.DB, id.Email, oidcRandom(), name, role); cerr != nil {
		logf("oidc: provision %q: %v", id.Email, cerr)
		return nil, nil, "sso"
	}
	if u, err = models.GetUserByExactEmail(s.DB, id.Email); err != nil || u == nil {
		logf("oidc: re-reading newly provisioned account %q: %v", id.Email, err)
		return nil, nil, "sso"
	}
	if key == "" {
		logf("oidc: %q was created without being linked: the ID token has no sub claim", u.Email)
		return u, nil, ""
	}
	howCode := models.SSOLinkHowVerifiedEmail
	if pol.Mode == oidcPolicyClaim {
		howCode = models.SSOLinkHowClaim
	}
	return u, &oidcPendingLink{UserID: u.ID, Email: u.Email, Identity: id.SSOIdentity, How: "account created from a verified email", HowCode: howCode, Policy: pol}, ""
}

// completeOIDCLink makes a pending first-time link, at the point the sign-in
// has passed every gate. It fails if the account was linked to another
// identity in the meantime, or the identity to another account, or the
// database cannot guarantee one account per identity; the sign-in must then
// be refused.
func (s *Server) completeOIDCLink(r *http.Request, link *oidcPendingLink) error {
	label := link.Policy.logLabel()
	// Issue #158 review: one identity, one account rests on the unique
	// index. Its migration step only logs a failure, so check before every
	// link and refuse (fail closed) when it is not there.
	if err := appdb.SSOLinkIndexError(s.DB); err != nil {
		log.Printf("oidc: rejecting sign-in for %q: refusing to link the account to subject %q at %q because the database cannot guarantee one account per identity: %v; search the startup log for 'MIGRATION FAILED', fix the cause and restart CaddyUI [%s]",
			link.Email, link.Identity.Subject, link.Identity.Issuer, err, label)
		return err
	}
	if link.HowCode == models.SSOLinkHowExistingTrust {
		// The account may have been promoted while the second factor was
		// pending. Same rule as in resolveOIDCAccount.
		if u, err := models.GetUserByID(s.DB, link.UserID); err != nil || isAdminUser(u) {
			log.Printf("oidc: rejecting sign-in for %q: %v [%s]", link.Email, errSSOLinkAdmin, label)
			return errSSOLinkAdmin
		}
	}
	if err := models.LinkUserSSO(s.DB, link.UserID, link.Identity, link.HowCode); err != nil {
		log.Printf("oidc: rejecting sign-in for %q: could not link the account to subject %q at %q: %v [%s]",
			link.Email, link.Identity.Subject, link.Identity.Issuer, err, label)
		return err
	}
	log.Printf("oidc: linked %q to subject %q at %q (%s) [%s]", link.Email, link.Identity.Subject, link.Identity.Issuer, link.How, label)
	// Written as CaddyUI's own entry, which only administrators see: the
	// detail names the verification policy, and a non-admin sees their own
	// rows (activityVisibleTo).
	_ = models.LogActivity(s.DB, 0, activitySystemActor, "sso_link", link.Email,
		fmt.Sprintf("linked to subject %q at %s; matched by %s; ip:%s; %s", link.Identity.Subject, link.Identity.Issuer, link.How, clientIPFromRequest(r), label), true)
	return nil
}

// oidcLinkErrorCode is the login error for a link that could not be made.
func oidcLinkErrorCode(err error) string {
	switch {
	case errors.Is(err, models.ErrSSOLinkConflict):
		return "sso_linked"
	case errors.Is(err, errSSOLinkAdmin):
		return "sso_email"
	}
	return "sso"
}
