// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"html"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	totplib "github.com/pquerna/otp/totp"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #158, round 2 of review. Each test names the review item it covers.

func enableTOTP(t *testing.T, s *Server, u *models.User) string {
	t.Helper()
	key, err := totplib.Generate(totplib.GenerateOpts{Issuer: "CaddyUI", AccountName: u.Email})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.SetUserTOTP(s.DB, u.ID, key.Secret(), true); err != nil {
		t.Fatal(err)
	}
	return key.Secret()
}

func totpCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totplib.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// --- item 1: the pending link is bound to the SSO browser --------------------

// The reviewer's attack: someone who can make the provider report a TOTP
// account's address signs in through SSO with their own subject, then sends
// the /login/totp?t= link to the account's owner. The owner's code must not
// link the account to the sender's identity.
func TestOIDCTOTPTokenFixationDoesNotLinkTheSendersIdentity(t *testing.T) {
	for _, c := range []struct {
		name, mode, claim string
		claims            map[string]any
	}{
		{"existing-accounts policy", oidcPolicyExisting, "", map[string]any{"email": "victim@example.com", "sub": "attacker-sub"}},
		{"user-settable claim", oidcPolicyClaim, "mailbox_verified", map[string]any{"email": "victim@example.com", "mailbox_verified": true, "sub": "attacker-sub"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newFakeIdP(t)
			s := oidcCallbackTestServer(t, p.srv.URL)
			tpls, err := parseTemplates(os.DirFS("../../web/templates"))
			if err != nil {
				t.Fatal(err)
			}
			s.Templates = tpls
			setOIDCPolicy(t, s, c.mode, c.claim, "true")
			victim := mustCreateUser(t, s, "victim@example.com")
			secret := enableTOTP(t, s, victim)

			// The sender's browser completes SSO and gets the token.
			p.claims = c.claims
			res := ssoSignIn(t, s, p)
			if !strings.HasPrefix(res.loc, "/login/totp?t=") {
				t.Fatalf("redirect = %q, want the TOTP challenge; log:\n%s", res.loc, res.log)
			}
			tok := strings.TrimPrefix(res.loc, "/login/totp?t=")
			_ = ssoLinkCookie(t, res.rec) // the sender's browser holds it; the owner's does not

			// The owner opens the link: no link notice is shown to them.
			page := httptest.NewRecorder()
			s.getTOTPVerify(page, httptest.NewRequest(http.MethodGet, "/login/totp?t="+tok, nil))
			if !strings.Contains(page.Body.String(), `name="token"`) || strings.Contains(page.Body.String(), "data-sso-link-notice") {
				t.Errorf("the TOTP page did not render, or shows the link notice in a browser the link is not bound to:\n%s", page.Body.String())
			}

			// The owner enters their code, without the cookie (and with a
			// forged one): they sign in to their own account, unlinked.
			for _, cookie := range []*http.Cookie{nil, {Name: oidcLinkCookie, Value: "forged"}} {
				if cookie != nil {
					res = ssoSignIn(t, s, p)
					tok = strings.TrimPrefix(res.loc, "/login/totp?t=")
				}
				var buf bytes.Buffer
				prev := log.Writer()
				log.SetOutput(&buf)
				rec := postTOTP(s, tok, totpCode(t, secret), cookie)
				log.SetOutput(prev)
				if rec.Header().Get("Location") != "/" {
					t.Fatalf("TOTP verify: %d %q", rec.Code, rec.Header().Get("Location"))
				}
				if u := sessionUser(t, s, rec); u == nil || u.ID != victim.ID {
					t.Fatalf("signed in as %+v, want the owner", u)
				}
				if got := reloadUser(t, s, victim.ID); got.SSOLinked() {
					t.Fatalf("the owner's code linked their account to %q", got.SSOLinkSubject)
				}
				if !strings.Contains(buf.String(), "the second factor was entered in a different browser") {
					t.Errorf("refused link not logged:\n%s", buf.String())
				}
				if _, ok := s.pendingSSOLink.Load(tok); ok {
					t.Error("the pending link outlived the token")
				}
				// The TOTP lockout counter is per account: let the next
				// round start clean.
				_, _ = s.DB.Exec(`DELETE FROM activity_log`)
			}
		})
	}
}

// The legitimate flow: the browser that completed SSO sees what will be
// linked and gets the link; the cookie is HttpOnly, SameSite=Lax, limited
// to the TOTP page and short-lived, and Secure behind TLS.
func TestOIDCTOTPLinkCookieAndNotice(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	tpls, err := parseTemplates(os.DirFS("../../web/templates"))
	if err != nil {
		t.Fatal(err)
	}
	s.Templates = tpls
	u := mustCreateUser(t, s, "u@example.com")
	secret := enableTOTP(t, s, u)
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "owner-<sub>"}
	res := ssoSignIn(t, s, p)
	tok := strings.TrimPrefix(res.loc, "/login/totp?t=")
	var set *http.Cookie
	for _, c := range res.rec.Result().Cookies() {
		if c.Name == oidcLinkCookie {
			set = c
		}
	}
	if set == nil || !set.HttpOnly || set.SameSite != http.SameSiteLaxMode || set.Path != "/login/totp" || set.MaxAge != 300 || len(set.Value) < 40 {
		t.Fatalf("link cookie = %+v", set)
	}

	req := httptest.NewRequest(http.MethodGet, "/login/totp?t="+tok, nil)
	req.AddCookie(&http.Cookie{Name: oidcLinkCookie, Value: set.Value})
	page := httptest.NewRecorder()
	s.getTOTPVerify(page, req)
	body := page.Body.String()
	if !strings.Contains(body, "data-sso-link-notice") || !strings.Contains(body, html.EscapeString("owner-<sub>")) || !strings.Contains(body, p.srv.URL) {
		t.Errorf("the bound browser is not told what will be linked:\n%s", body)
	}
	if strings.Contains(body, "owner-<sub>") {
		t.Error("the subject was rendered unescaped")
	}

	rec := postTOTP(s, tok, totpCode(t, secret), &http.Cookie{Name: oidcLinkCookie, Value: set.Value})
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("TOTP verify: %q", rec.Header().Get("Location"))
	}
	if got := reloadUser(t, s, u.ID); got.SSOLinkSubject != "owner-<sub>" {
		t.Fatalf("not linked from the bound browser: %+v", got)
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		cleared = cleared || (c.Name == oidcLinkCookie && c.MaxAge < 0)
	}
	if !cleared {
		t.Error("the link cookie was not cleared")
	}

	// Over plain HTTP the cookie keeps its unprefixed name and is not
	// Secure (a browser would drop a Secure cookie set over HTTP).
	if set.Name != oidcLinkCookie || set.Secure {
		t.Errorf("plain-HTTP link cookie = %+v", set)
	}

	// Over TLS (directly or behind a proxy saying so) it is a __Host-
	// cookie: Secure, Path=/, no Domain.
	for _, tlsReq := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "https://caddyui.example.test/auth/oidc/callback", nil),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback", nil)
			r.Header.Set("X-Forwarded-Proto", "https")
			return r
		}(),
	} {
		w := httptest.NewRecorder()
		setOIDCLinkCookie(w, tlsReq, "v")
		c := w.Result().Cookies()[0]
		if c.Name != oidcLinkCookieSecure || !c.Secure || c.Path != "/" || c.Domain != "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Errorf("TLS link cookie = %+v, want __Host-caddyui_sso_link, Secure, Path=/, no Domain", c)
		}
	}
}

// Review round 3: over TLS only the __Host- cookie binds the link. A cookie
// under the plain name, which a sibling subdomain or an injected plain-HTTP
// response can plant, never counts, even with the right value; neither does
// a __Host- cookie with the wrong value. A wrong code from the bound browser
// keeps the link notice on the re-rendered page.
func TestOIDCTOTPLinkCookieOverTLS(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	tpls, err := parseTemplates(os.DirFS("../../web/templates"))
	if err != nil {
		t.Fatal(err)
	}
	s.Templates = tpls
	u := mustCreateUser(t, s, "u@example.com")
	secret := enableTOTP(t, s, u)
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "owner"}

	behindTLS := func(r *http.Request) *http.Request {
		r.Header.Set("X-Forwarded-Proto", "https")
		return r
	}
	signIn := func() (string, *http.Cookie) {
		t.Helper()
		req := behindTLS(httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=auth-code&state=state-1", nil))
		req.AddCookie(&http.Cookie{Name: oidcStateCookie, Value: "state-1"})
		req.AddCookie(&http.Cookie{Name: oidcNonceCookie, Value: p.nonce})
		rec := httptest.NewRecorder()
		s.getOIDCCallback(rec, req)
		loc := rec.Header().Get("Location")
		if !strings.HasPrefix(loc, "/login/totp?t=") {
			t.Fatalf("redirect = %q, want the TOTP challenge", loc)
		}
		c := ssoLinkCookie(t, rec)
		if c.Name != oidcLinkCookieSecure {
			t.Fatalf("over TLS the link cookie is %q, want %q", c.Name, oidcLinkCookieSecure)
		}
		return strings.TrimPrefix(loc, "/login/totp?t="), c
	}
	submit := func(tok, code string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		form := url.Values{"token": {tok}, "code": {code}}
		req := behindTLS(httptest.NewRequest(http.MethodPost, "/login/totp", strings.NewReader(form.Encode())))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.postTOTPVerify(rec, req)
		return rec
	}

	// A plain-named cookie with the right value: signs in, does not link.
	tok, good := signIn()
	rec := submit(tok, totpCode(t, secret), &http.Cookie{Name: oidcLinkCookie, Value: good.Value})
	if rec.Header().Get("Location") != "/" || reloadUser(t, s, u.ID).SSOLinked() {
		t.Fatalf("plain-named cookie over TLS: %q, linked=%v; want signed in, not linked", rec.Header().Get("Location"), reloadUser(t, s, u.ID).SSOLinked())
	}
	// A forged __Host- cookie: signs in, does not link.
	tok, _ = signIn()
	rec = submit(tok, totpCode(t, secret), &http.Cookie{Name: oidcLinkCookieSecure, Value: "forged"})
	if rec.Header().Get("Location") != "/" || reloadUser(t, s, u.ID).SSOLinked() {
		t.Fatal("a forged __Host- cookie linked the account")
	}

	// The bound browser: a wrong code keeps the notice; an unbound one never sees it.
	tok, good = signIn()
	if body := submit(tok, "000000", good).Body.String(); !strings.Contains(body, "data-sso-link-notice") || !strings.Contains(body, "owner") {
		t.Errorf("the notice is gone after a wrong code in the bound browser:\n%s", body)
	}
	if body := submit(tok, "000000").Body.String(); !strings.Contains(body, `name="token"`) || strings.Contains(body, "data-sso-link-notice") {
		t.Error("the re-rendered page shows the notice in an unbound browser")
	}
	rec = submit(tok, totpCode(t, secret), good)
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("bound browser: %q", rec.Header().Get("Location"))
	}
	if got := reloadUser(t, s, u.ID); got.SSOLinkSubject != "owner" {
		t.Fatalf("the bound __Host- cookie did not link: %+v", got)
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		cleared = cleared || (c.Name == oidcLinkCookieSecure && c.MaxAge < 0 && c.Path == "/" && c.Secure)
	}
	if !cleared {
		t.Error("the __Host- link cookie was not cleared")
	}
}

// --- item 2: look-alike addresses --------------------------------------------

// Every one of these is a different address from admin@kodak.com, and each
// used to reach it through Go's strings.ToLower (İ → i, Kelvin sign → k) or
// MariaDB's collation. None may sign in to it, or create an account.
func TestOIDCLookAlikeEmailsNeverMatchAnAccount(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")
	admin := mustCreateUser(t, s, "admin@kodak.com")
	for _, email := range []string{
		"ADMİN@kodak.com",            // U+0130: strings.ToLower gives "admin"
		"admin@Kodak.com",            // Kelvin sign: strings.ToLower gives "k"
		"ádmin@kodak.com",            // accent: MariaDB unicode_ci
		"ａdmin@kodak.com",            // full-width a
		"admin@kodak.com ",           // no-break space
		"admin@kodak.com​",           // zero-width space
		"admin@kodak.com\x00",        // NUL
		"admin@kod ak.com",           // space
		"admin@kodak.com\nX: forged", // control character
	} {
		t.Run(strconv.Quote(email), func(t *testing.T) {
			p.claims = map[string]any{"email": email, "email_verified": true, "sub": "attacker"}
			res := ssoSignIn(t, s, p)
			expectRefused(t, s, res, "/login?error=sso_email")
			if !strings.Contains(res.log, "contains characters other than printable ASCII") {
				t.Errorf("refusal not explained:\n%s", res.log)
			}
			if got := reloadUser(t, s, admin.ID); got.SSOLinked() {
				t.Fatal("the account was linked to a look-alike address's identity")
			}
			var n int
			_ = s.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
			if n != 1 {
				t.Fatalf("%d accounts after a look-alike sign-in, want 1", n)
			}
		})
	}
	// ASCII letter case still folds: the provider may report ADMIN@KODAK.COM.
	p.claims = map[string]any{"email": " ADMIN@Kodak.COM ", "email_verified": true, "sub": "owner"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), admin)
}

func TestOIDCNormalizeEmailIsASCIIOnly(t *testing.T) {
	for in, want := range map[string]string{
		" User@Example.COM\t": "user@example.com",
		"ADMİN@x.test":        "admİn@x.test",
		"Kodak@x.test":        "Kodak@x.test",
		"ÀB@x.test":           "Àb@x.test",
	} {
		if got := oidcNormalizeEmail(in); got != want {
			t.Errorf("oidcNormalizeEmail(%q) = %q, want %q", in, got, want)
		}
	}
	for _, ok := range []string{"a@b.c", "first.last+tag@sub.example.com", "x@xn--exmple-cua.com"} {
		if !oidcEmailIsPlainASCII(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"a b@c", "a@b\x7f", "a@bé", "a@b\x01", ""} {
		if bad != "" && oidcEmailIsPlainASCII(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// On MariaDB the collation folds case, accents and widths, and pads
// spaces. An existing account whose address is not plain ASCII must not be
// reached by the plain ASCII address it folds to. Runs only with a scratch
// MariaDB (CADDYUI_TEST_MARIADB_DSN); internal/db covers the lookup itself
// in CI.
func TestOIDCLookAlikeEmailsMariaDB(t *testing.T) {
	dsn := os.Getenv("CADDYUI_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("CADDYUI_TEST_MARIADB_DSN is not set")
	}
	p := newFakeIdP(t)
	conn, err := appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	clean := func() {
		_, _ = conn.Exec(`SET FOREIGN_KEY_CHECKS=0`)
		for _, tbl := range []string{"sessions", "activity_log", "users", "settings"} {
			if _, err := conn.Exec("DELETE FROM `" + tbl + "`"); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = conn.Exec(`SET FOREIGN_KEY_CHECKS=1`)
	}
	clean()
	t.Cleanup(clean)
	s := &Server{DB: conn}
	for k, v := range map[string]string{
		settingOIDCEnabled: "1", settingOIDCIssuer: p.srv.URL, settingOIDCClientID: fakeIdPClientID,
		settingOIDCClientSecret: "client-secret", settingOIDCRedirectURL: "https://caddyui.example.test/auth/oidc/callback",
		settingOIDCAutoCreate: "1",
	} {
		if err := models.SetSetting(conn, k, v); err != nil {
			t.Fatal(err)
		}
	}
	other := mustCreateUser(t, s, "ádmin@example.com")
	if u, err := models.GetUserByEmail(conn, "admin@example.com"); err != nil || u.ID != other.ID {
		t.Fatalf("precondition: MariaDB no longer folds accents (%v, %v); this test proves nothing", u, err)
	}
	p.claims = map[string]any{"email": "admin@example.com", "email_verified": true, "sub": "plain-ascii-owner"}
	res := ssoSignIn(t, s, p)
	expectRefused(t, s, res, "/login?error=sso")
	if !strings.Contains(res.log, "only under the database's case or accent folding") {
		t.Errorf("refusal not explained:\n%s", res.log)
	}
	if reloadUser(t, s, other.ID).SSOLinked() {
		t.Error("the accented account was linked to the plain address's identity")
	}
}

// --- item 3: case-variant claim names -----------------------------------------

func TestOIDCCaseVariantClaimsAreRefused(t *testing.T) {
	base := map[string]any{"email": "u@example.com", "email_verified": true}
	cases := []struct {
		name   string
		mode   string
		extra  map[string]any
		raw    string
		reason string
	}{
		{"SUB", oidcPolicyStrict, map[string]any{"SUB": "attacker"}, "", `"SUB" differs from the claim "sub"`},
		{"Sub", oidcPolicyStrict, map[string]any{"Sub": "attacker"}, "", `"Sub" differs from the claim "sub"`},
		{"long s", oidcPolicyStrict, map[string]any{"ſub": "attacker"}, "", `"ſub" differs from the claim "sub"`},
		{"EMAIL", oidcPolicyStrict, map[string]any{"EMAIL": "admin@example.com"}, "", `"EMAIL" differs from the claim "email"`},
		{"Email_Verified", oidcPolicyStrict, map[string]any{"Email_Verified": false}, "", `"Email_Verified" differs from the claim "email_verified"`},
		{"EMAIL_VERIFIED, existing policy", oidcPolicyExisting, map[string]any{"EMAIL_VERIFIED": true}, "", `"EMAIL_VERIFIED" differs from the claim "email_verified"`},
		{"NONCE", oidcPolicyStrict, map[string]any{"NONCE": "x"}, "", `"NONCE" differs from the claim "nonce"`},
		{"policy claim", oidcPolicyClaim, map[string]any{"mailbox_verified": true, "Mailbox_Verified": true}, "", `"Mailbox_Verified" differs from the claim "mailbox_verified"`},
		{"duplicate email_verified", oidcPolicyStrict, nil, `"email_verified":false`, `the claim "email_verified" appears more than once`},
		{"duplicate sub", oidcPolicyStrict, nil, `"sub":"attacker"`, `the claim "sub" appears more than once`},
	}
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetOIDCTestState(t, s)
			setOIDCPolicy(t, s, c.mode, "mailbox_verified", "true")
			u := mustCreateUser(t, s, "u@example.com")
			p.claims = map[string]any{}
			for k, v := range base {
				p.claims[k] = v
			}
			for k, v := range c.extra {
				p.claims[k] = v
			}
			p.rawClaims = c.raw
			defer func() { p.rawClaims = "" }()
			res := ssoSignIn(t, s, p)
			expectRefused(t, s, res, "/login?error=sso")
			if !strings.Contains(res.log, "oidc: rejecting sign-in: ID token claims are ambiguous: ") || !strings.Contains(res.log, c.reason) {
				t.Errorf("refusal not explained (want %s):\n%s", c.reason, res.log)
			}
			if reloadUser(t, s, u.ID).SSOLinked() {
				t.Error("linked from an ambiguous token")
			}
			assertNoTokenInLog(t, p, res.log)
		})
	}
	// The same token without the variant signs in: the refusal is the
	// variant, not something else about the token.
	resetOIDCTestState(t, s)
	setOIDCPolicy(t, s, "", "", "")
	u := mustCreateUser(t, s, "u@example.com")
	p.claims = base
	expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
}

func TestOIDCClaimKeyProblem(t *testing.T) {
	for payload, want := range map[string]string{
		`{"sub":"a","email":"b"}`:                   "",
		`{"sub":"a","groups":["x"],"Groups":["y"]}`: "", // not protected; read by exact key
		`{"sub":"a","SUB":"b"}`:                     `"SUB" differs`,
		`{"ſub":"b","sub":"a"}`:                     `differs from the claim "sub"`,
		`{"sub":"a","sub":"b"}`:                     "appears more than once",
		`[1]`:                                       "not a JSON object",
		`{"sub":`:                                   "not valid JSON",
	} {
		got := oidcClaimKeyProblem([]byte(payload))
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", payload, got, want)
		}
	}
	if got := oidcClaimKeyProblem([]byte(`{"my_claim":true,"MY_CLAIM":false}`), "my_claim"); !strings.Contains(got, `"MY_CLAIM"`) {
		t.Errorf("policy claim variant: %q", got)
	}
}

// --- item 4: log lines cannot be forged ---------------------------------------

func TestOIDCLogLinesCannotBeForged(t *testing.T) {
	const forged = "\n2026/01/01 00:00:00 oidc: FORGED admin signed in\r\n"
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")
	_ = models.SetSetting(s.DB, settingOIDCGroupsClaim, "groups")
	victim := mustCreateUser(t, s, "victim@example.com")
	linked := models.SSOIdentity{Issuer: p.srv.URL, Subject: "victim" + forged}
	if err := models.LinkUserSSO(s.DB, victim.ID, linked, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	prevFlags := log.Flags()
	log.SetFlags(0)
	t.Cleanup(func() { log.SetFlags(prevFlags) })
	for _, claims := range []map[string]any{
		{"email": "x@example.com" + forged, "email_verified": true, "sub": "s1"},                                   // refused: not plain ASCII
		{"email": "victim@example.com", "email_verified": true, "sub": "attacker" + forged},                        // refused: linked to another identity
		{"email": "new@example.com", "email_verified": true, "sub": "new" + forged, "groups": []any{"g" + forged}}, // created and linked
		{"email": "u@elsewhere.test", "email_verified": true, "sub": "s2"},
	} {
		if claims["email"] == "u@elsewhere.test" {
			_ = models.SetSetting(s.DB, settingOIDCAllowedDomains, "example.com")
		}
		p.claims = claims
		res := ssoSignIn(t, s, p)
		for _, line := range strings.Split(strings.TrimSuffix(res.log, "\n"), "\n") {
			if !strings.HasPrefix(line, "oidc: ") {
				t.Errorf("a token value started its own log line: %q\nfull log:\n%s", line, res.log)
			}
		}
		if strings.Contains(res.log, "\r") {
			t.Errorf("raw CR in the log:\n%q", res.log)
		}
	}
}

// --- item 6: the existing-accounts policy and administrators --------------------

func TestOIDCExistingPolicyNeverTrustsAnAdministratorsAccount(t *testing.T) {
	newAdmin := func(t *testing.T, s *Server, email, hash string) *models.User {
		t.Helper()
		if _, err := models.CreateUser(s.DB, email, hash, email, models.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		u, _ := models.GetUserByEmail(s.DB, email)
		return u
	}
	t.Run("admin account", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		admin := newAdmin(t, s, "admin@example.com", "x")
		p.claims = map[string]any{"email": "admin@example.com", "sub": "attacker"}
		res := ssoSignIn(t, s, p)
		expectRefused(t, s, res, "/login?error=sso_email")
		if !strings.Contains(res.log, "an administrator account is never matched by an unverified email") {
			t.Errorf("refusal not explained:\n%s", res.log)
		}
		if reloadUser(t, s, admin.ID).SSOLinked() {
			t.Error("an administrator's account was linked from an unverified email")
		}
		if activityCount(t, s, "login_fail_sso") != 1 {
			t.Error("the refusal is not in the Activity Log")
		}
		// A verified email still signs the administrator in and links them.
		p.claims = map[string]any{"email": "admin@example.com", "email_verified": true, "sub": "admin-sub"}
		expectSignedInAs(t, s, ssoSignIn(t, s, p), admin)
		if got := reloadUser(t, s, admin.ID); got.SSOLinkHow != models.SSOLinkHowVerifiedEmail {
			t.Errorf("link origin = %q", got.SSOLinkHow)
		}
	})
	t.Run("pending administrator invitation", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		// What postInviteUser creates: an admin-role stub with no password.
		invited := newAdmin(t, s, "invited@example.com", "")
		p.claims = map[string]any{"email": "invited@example.com", "sub": "attacker"}
		expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_email")
		if reloadUser(t, s, invited.ID).SSOLinked() {
			t.Error("a pending administrator invitation was claimed")
		}
	})
	t.Run("admin with TOTP: refused before the two-factor prompt", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		admin := newAdmin(t, s, "admin@example.com", "x")
		enableTOTP(t, s, admin)
		p.claims = map[string]any{"email": "admin@example.com", "sub": "attacker"}
		res := ssoSignIn(t, s, p)
		if strings.HasPrefix(res.loc, "/login/totp") {
			t.Fatal("an unverified email reached an administrator's two-factor prompt")
		}
		expectRefused(t, s, res, "/login?error=sso_email")
	})
	t.Run("promoted while the second factor was pending", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		u := mustCreateUser(t, s, "u@example.com")
		secret := enableTOTP(t, s, u)
		p.claims = map[string]any{"email": "u@example.com", "sub": "s1"}
		res := ssoSignIn(t, s, p)
		tok := strings.TrimPrefix(res.loc, "/login/totp?t=")
		cookie := ssoLinkCookie(t, res.rec)
		if err := models.UpdateUser(s.DB, u.ID, "u", models.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		rec := postTOTP(s, tok, totpCode(t, secret), cookie)
		if rec.Header().Get("Location") != "/login?error=sso_email" || sessionUser(t, s, rec) != nil {
			t.Fatalf("got %q, want the sign-in refused", rec.Header().Get("Location"))
		}
		if reloadUser(t, s, u.ID).SSOLinked() {
			t.Error("linked after promotion to administrator")
		}
	})
	t.Run("non-admin pending invitation is an existing account", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		if _, err := models.CreateUser(s.DB, "bob@example.com", "", "bob@example.com", models.RoleUser); err != nil {
			t.Fatal(err)
		}
		bob, _ := models.GetUserByEmail(s.DB, "bob@example.com")
		p.claims = map[string]any{"email": "bob@example.com", "sub": "bob-sub"}
		expectSignedInAs(t, s, ssoSignIn(t, s, p), bob)
	})
}

// --- item 7: how each link was made -------------------------------------------

func TestOIDCLinkRecordsHowItWasMade(t *testing.T) {
	cases := []struct {
		name, mode string
		claims     map[string]any
		autoCreate bool
		want       string
	}{
		{"strict", oidcPolicyStrict, map[string]any{"email_verified": true}, false, models.SSOLinkHowVerifiedEmail},
		{"claim", oidcPolicyClaim, map[string]any{"mailbox_verified": true}, false, models.SSOLinkHowClaim},
		{"existing, unverified", oidcPolicyExisting, map[string]any{}, false, models.SSOLinkHowExistingTrust},
		{"existing, verified", oidcPolicyExisting, map[string]any{"email_verified": true}, false, models.SSOLinkHowVerifiedEmail},
		{"claim, created", oidcPolicyClaim, map[string]any{"mailbox_verified": true}, true, models.SSOLinkHowClaim},
		{"strict, created", oidcPolicyStrict, map[string]any{"email_verified": true}, true, models.SSOLinkHowVerifiedEmail},
	}
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetOIDCTestState(t, s)
			setOIDCPolicy(t, s, c.mode, "mailbox_verified", "true")
			if c.autoCreate {
				_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")
			} else {
				mustCreateUser(t, s, "u@example.com")
			}
			p.claims = map[string]any{"email": "u@example.com", "sub": "s-" + c.name}
			for k, v := range c.claims {
				p.claims[k] = v
			}
			res := ssoSignIn(t, s, p)
			u, err := models.GetUserByEmail(s.DB, "u@example.com")
			if err != nil {
				t.Fatalf("%v\n%s", err, res.log)
			}
			expectSignedInAs(t, s, res, u)
			if u.SSOLinkHow != c.want {
				t.Errorf("link origin = %q, want %q", u.SSOLinkHow, c.want)
			}
		})
	}
}

func TestUsersPageFlagsALinkFromAnUnverifiedEmail(t *testing.T) {
	e := newSecEnv(t)
	alice := strconv.FormatInt(e.ids["alice"], 10)
	if err := models.LinkUserSSO(e.db, e.ids["alice"], models.SSOIdentity{Issuer: "https://idp.example", Subject: "a"}, models.SSOLinkHowExistingTrust); err != nil {
		t.Fatal(err)
	}
	if err := models.LinkUserSSO(e.db, e.ids["bob"], models.SSOIdentity{Issuer: "https://idp.example", Subject: "b"}, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	en := translations().Catalog("en")
	body := e.do(t, "admin", http.MethodGet, "/users/"+alice+"/edit", nil).Body.String()
	for _, w := range []string{`data-sso-link-unverified`, `data-sso-link-how="existing_trust"`, html.EscapeString(en["page.users.sso_link.unverified_help"])} {
		if !strings.Contains(body, w) {
			t.Errorf("alice's page lacks %q", w)
		}
	}
	bob := strconv.FormatInt(e.ids["bob"], 10)
	if body := e.do(t, "admin", http.MethodGet, "/users/"+bob+"/edit", nil).Body.String(); strings.Contains(body, "data-sso-link-unverified") || !strings.Contains(body, `data-sso-link-how="verified_email"`) {
		t.Error("bob's verified link is flagged as unverified, or its origin is missing")
	}
	list := e.do(t, "admin", http.MethodGet, "/users", nil).Body.String()
	if strings.Count(list, "data-sso-link-unverified") != 1 || strings.Count(list, "data-sso-linked") != 2 {
		t.Errorf("Users list: %d unverified badges, %d linked badges; want 1 and 2",
			strings.Count(list, "data-sso-link-unverified"), strings.Count(list, "data-sso-linked"))
	}
}

// --- item 8: no link without the unique index ------------------------------------

func TestOIDCLinkRefusedWithoutTheUniqueIndex(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	linked := mustCreateUser(t, s, "linked@example.com")
	if err := models.LinkUserSSO(s.DB, linked.ID, models.SSOIdentity{Issuer: p.srv.URL, Subject: "linked-sub"}, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	u := mustCreateUser(t, s, "u@example.com")
	if _, err := s.DB.Exec(`DROP INDEX idx_users_sso_link_key`); err != nil {
		t.Fatal(err)
	}
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "s1"}
	res := ssoSignIn(t, s, p)
	expectRefused(t, s, res, "/login?error=sso")
	if !strings.Contains(res.log, "the database cannot guarantee one account per identity") || !strings.Contains(res.log, "MIGRATION FAILED") {
		t.Errorf("refusal not explained:\n%s", res.log)
	}
	if reloadUser(t, s, u.ID).SSOLinked() {
		t.Error("linked without the unique index")
	}
	// An account already linked needs no new link and still signs in.
	p.claims = map[string]any{"email": "linked@example.com", "email_verified": true, "sub": "linked-sub"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), linked)
}

// --- item 9: the link's Activity Log entry is administrators' only -------------

func TestOIDCLinkActivityIsHiddenFromNonAdmins(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	setOIDCPolicy(t, s, oidcPolicyClaim, "mailbox_verified", "true")
	u := mustCreateUser(t, s, "u@example.com")
	p.claims = map[string]any{"email": "u@example.com", "mailbox_verified": true, "sub": "s1"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
	entries, err := models.ListActivity(s.DB, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var link *models.Activity
	for i := range entries {
		if entries[i].Action == "sso_link" {
			link = &entries[i]
		}
	}
	if link == nil || link.Actor != activitySystemActor || link.Target != "u@example.com" || !strings.Contains(link.Detail, `claim "mailbox_verified"`) {
		t.Fatalf("sso_link entry = %+v", link)
	}
	for _, a := range s.activityVisibleTo(u, entries) {
		if strings.Contains(a.Detail, "mailbox_verified") || strings.Contains(a.Detail, "verification policy") {
			t.Errorf("the account's own Activity Log shows the policy: %+v", a)
		}
	}
	admin := &models.User{Email: "admin@example.com", Role: models.RoleAdmin}
	found := false
	for _, a := range s.activityVisibleTo(admin, entries) {
		found = found || a.Action == "sso_link"
	}
	if !found {
		t.Error("administrators do not see the link")
	}
}
