// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	totplib "github.com/pquerna/otp/totp"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #158: the configurable email-verification policy and the stable
// identity link, driven end to end through the real callback against the
// fake identity provider in oidc_callback_diagnostics_test.go, which signs
// genuine RS256 ID tokens so go-oidc verifies them as in production.

type ssoResult struct {
	loc string
	log string
	rec *httptest.ResponseRecorder
}

// ssoSignIn runs one callback and returns where it went, what it logged and
// the response (for the session cookie).
func ssoSignIn(t *testing.T, s *Server, p *fakeIdP) ssoResult {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	req := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=auth-code&state=state-1", nil)
	req.AddCookie(&http.Cookie{Name: oidcStateCookie, Value: "state-1"})
	req.AddCookie(&http.Cookie{Name: oidcNonceCookie, Value: p.nonce})
	rec := httptest.NewRecorder()
	s.getOIDCCallback(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback: HTTP %d, want 303; log:\n%s", rec.Code, buf.String())
	}
	return ssoResult{loc: rec.Header().Get("Location"), log: buf.String(), rec: rec}
}

// sessionUser is the account the response signed in, or nil.
func sessionUser(t *testing.T, s *Server, rec *httptest.ResponseRecorder) *models.User {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookie && c.Value != "" && c.MaxAge >= 0 {
			u, err := auth.UserFromSession(s.DB, c.Value)
			if err != nil {
				t.Fatalf("session cookie set but no session: %v", err)
			}
			return u
		}
	}
	return nil
}

// resetOIDCTestState empties the accounts and the Activity Log and turns
// auto-create and the domain list off, so one database can serve many cases.
func resetOIDCTestState(t *testing.T, s *Server) {
	t.Helper()
	for _, q := range []string{`DELETE FROM sessions`, `DELETE FROM users`, `DELETE FROM activity_log`} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{settingOIDCAutoCreate: "0", settingOIDCAllowedDomains: ""} {
		if err := models.SetSetting(s.DB, k, v); err != nil {
			t.Fatal(err)
		}
	}
}

// postTOTP submits the second-factor form, from the browser holding cookie
// (nil: a browser without the SSO link cookie).
func postTOTP(s *Server, tok, code string, cookie *http.Cookie) *httptest.ResponseRecorder {
	form := url.Values{"token": {tok}, "code": {code}}
	req := httptest.NewRequest(http.MethodPost, "/login/totp", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	s.postTOTPVerify(rec, req)
	return rec
}

// ssoLinkCookie is the link-binding cookie the callback set (under either
// name), or fails.
func ssoLinkCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if (c.Name == oidcLinkCookie || c.Name == oidcLinkCookieSecure) && c.Value != "" {
			return &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	t.Fatal("the callback set no SSO link cookie")
	return nil
}

func setOIDCPolicy(t *testing.T, s *Server, mode, claim, value string) {
	t.Helper()
	for k, v := range map[string]string{
		settingOIDCVerificationPolicy: mode,
		settingOIDCVerificationClaim:  claim,
		settingOIDCVerificationValue:  value,
	} {
		if err := models.SetSetting(s.DB, k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func mustCreateUser(t *testing.T, s *Server, email string) *models.User {
	t.Helper()
	if _, err := models.CreateUser(s.DB, email, "x", "User", models.RoleView); err != nil {
		t.Fatal(err)
	}
	u, err := models.GetUserByEmail(s.DB, email)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func reloadUser(t *testing.T, s *Server, id int64) *models.User {
	t.Helper()
	u, err := models.GetUserByID(s.DB, id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func activityCount(t *testing.T, s *Server, action string) int {
	t.Helper()
	var n int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// expectSignedInAs fails unless the result is a completed sign-in as want.
func expectSignedInAs(t *testing.T, s *Server, res ssoResult, want *models.User) {
	t.Helper()
	if res.loc != "/" {
		t.Fatalf("redirect = %q, want / (signed in as %s); log:\n%s", res.loc, want.Email, res.log)
	}
	got := sessionUser(t, s, res.rec)
	if got == nil || got.ID != want.ID {
		t.Fatalf("signed in as %+v, want account %d (%s)", got, want.ID, want.Email)
	}
}

func expectRefused(t *testing.T, s *Server, res ssoResult, wantLoc string) {
	t.Helper()
	if res.loc != wantLoc {
		t.Fatalf("redirect = %q, want %q; log:\n%s", res.loc, wantLoc, res.log)
	}
	if u := sessionUser(t, s, res.rec); u != nil {
		t.Fatalf("a refused sign-in issued a session for %s", u.Email)
	}
}

// --- the default is exactly what earlier releases did ----------------------

// Every token shape below gets the same outcome with no policy stored, with
// "strict" stored, and with a value this release does not recognise — the
// outcomes every release before issue #158 produced.
func TestOIDCDefaultPolicyIsTodaysBehaviour(t *testing.T) {
	cases := []struct {
		name       string
		claims     map[string]any
		existing   bool
		autoCreate bool
		domains    string
		want       string
	}{
		{"verified, existing account", map[string]any{"email": "u@example.com", "email_verified": true}, true, false, "", "/"},
		{"verified, upper-case email, existing account", map[string]any{"email": " U@Example.COM ", "email_verified": true}, true, false, "", "/"},
		{"verified, no account, auto-create off", map[string]any{"email": "u@example.com", "email_verified": true}, false, false, "", "/login?error=sso_nouser"},
		{"verified, no account, auto-create on", map[string]any{"email": "u@example.com", "email_verified": true}, false, true, "", "/"},
		{"email_verified false, existing account", map[string]any{"email": "u@example.com", "email_verified": false}, true, true, "", "/login?error=sso_email"},
		{"email_verified missing, existing account", map[string]any{"email": "u@example.com"}, true, true, "", "/login?error=sso_email"},
		{"email_verified null, existing account", map[string]any{"email": "u@example.com", "email_verified": nil}, true, true, "", "/login?error=sso_email"},
		{"email_verified string true", map[string]any{"email": "u@example.com", "email_verified": "true"}, true, true, "", "/login?error=sso"},
		{"email_verified number 1", map[string]any{"email": "u@example.com", "email_verified": 1}, true, true, "", "/login?error=sso"},
		{"no email", map[string]any{"email_verified": true}, true, true, "", "/login?error=sso_email"},
		{"verified, domain not allowed", map[string]any{"email": "u@example.com", "email_verified": true}, true, true, "example.org", "/login?error=sso_domain"},
		{"verified, domain allowed", map[string]any{"email": "u@example.com", "email_verified": true}, true, true, "example.com", "/"},
		// Claims other policies use must change nothing under the default.
		{"xms_edov true, no email_verified", map[string]any{"email": "u@example.com", "xms_edov": true}, true, true, "", "/login?error=sso_email"},
	}
	// One provider and one database per stored value (opening a database
	// runs every migration); each case starts from an empty one.
	p := newFakeIdP(t)
	for _, stored := range []string{"", "strict", "Strict", "no-such-policy"} {
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, stored, "xms_edov", "true")
		for _, c := range cases {
			t.Run(stored+"/"+c.name, func(t *testing.T) {
				resetOIDCTestState(t, s)
				p.claims = c.claims
				p.idToken = ""
				if c.autoCreate {
					_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")
				}
				if c.domains != "" {
					_ = models.SetSetting(s.DB, settingOIDCAllowedDomains, c.domains)
				}
				if c.existing {
					mustCreateUser(t, s, "u@example.com")
				}
				res := ssoSignIn(t, s, p)
				if res.loc != c.want {
					t.Fatalf("redirect = %q, want %q; log:\n%s", res.loc, c.want, res.log)
				}
				if c.want == "/" {
					if u := sessionUser(t, s, res.rec); u == nil || u.Email != "u@example.com" {
						t.Fatalf("signed in as %+v, want u@example.com", u)
					}
				} else if u := sessionUser(t, s, res.rec); u != nil {
					t.Fatalf("refused sign-in issued a session for %s", u.Email)
				}
				if !strings.Contains(res.log, "[verification policy: email_verified]") && c.want != "/" {
					t.Errorf("refusal does not name the policy in effect:\n%s", res.log)
				}
				// The same refusal line as every earlier release, from the
				// same place: the verification gate, before any account
				// lookup.
				if c.want == "/login?error=sso_email" && !strings.Contains(res.log, "oidc: rejecting sign-in: email empty or unverified (") {
					t.Errorf("not refused at the verification gate:\n%s", res.log)
				}
				assertNoTokenInLog(t, p, res.log)
			})
		}
	}
}

// --- identity linking --------------------------------------------------------

func TestOIDCFirstSignInLinksTheAccount(t *testing.T) {
	p := newFakeIdP(t)
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "sub-A", "oid": "00000000-0000-0000-0000-00000000000a", "tid": "tenant-1"}
	s := oidcCallbackTestServer(t, p.srv.URL)
	u := mustCreateUser(t, s, "u@example.com")

	res := ssoSignIn(t, s, p)
	expectSignedInAs(t, s, res, u)

	got := reloadUser(t, s, u.ID)
	if !got.SSOLinked() || got.SSOLinkKey != models.SSOLinkKey(p.srv.URL, "sub-A") {
		t.Fatalf("account not linked to (issuer, sub-A): %+v", got)
	}
	if got.SSOLinkIssuer != p.srv.URL || got.SSOLinkSubject != "sub-A" || got.SSOLinkOID != "00000000-0000-0000-0000-00000000000a" || got.SSOLinkTID != "tenant-1" || !got.SSOLinkedAt.Valid {
		t.Fatalf("link details not recorded: %+v", got)
	}
	if !strings.Contains(res.log, `oidc: linked "u@example.com" to subject "sub-A"`) || !strings.Contains(res.log, "(verified email)") {
		t.Errorf("link not logged:\n%s", res.log)
	}
	if activityCount(t, s, "sso_link") != 1 {
		t.Error("the link was not written to the Activity Log")
	}
	// A second sign-in is matched by the link and does not link again.
	res = ssoSignIn(t, s, p)
	expectSignedInAs(t, s, res, u)
	if activityCount(t, s, "sso_link") != 1 {
		t.Error("an already-linked account was linked again")
	}
}

// The takeover the link exists to stop: another subject presenting a linked
// account's (verified) email. Refused under every policy.
func TestOIDCDifferentSubjectPresentingALinkedEmailIsRefused(t *testing.T) {
	for _, pol := range []string{oidcPolicyStrict, oidcPolicyClaim, oidcPolicyExisting} {
		t.Run(pol, func(t *testing.T) {
			p := newFakeIdP(t)
			s := oidcCallbackTestServer(t, p.srv.URL)
			setOIDCPolicy(t, s, pol, "mailbox_verified", "true")
			victim := mustCreateUser(t, s, "victim@example.com")
			p.claims = map[string]any{"email": "victim@example.com", "email_verified": true, "mailbox_verified": true, "sub": "victim-sub"}
			expectSignedInAs(t, s, ssoSignIn(t, s, p), victim)

			p.claims = map[string]any{"email": "victim@example.com", "email_verified": true, "mailbox_verified": true, "sub": "attacker-sub"}
			res := ssoSignIn(t, s, p)
			expectRefused(t, s, res, "/login?error=sso_linked")
			if !strings.Contains(res.log, "the account is linked to a different identity") || !strings.Contains(res.log, `"attacker-sub"`) {
				t.Errorf("refusal not explained:\n%s", res.log)
			}
			if !strings.Contains(res.log, "[verification policy: ") {
				t.Errorf("refusal does not name the policy:\n%s", res.log)
			}
			if activityCount(t, s, "login_fail_sso") != 1 {
				t.Error("the refused takeover is not in the Activity Log")
			}
			if got := reloadUser(t, s, victim.ID); got.SSOLinkSubject != "victim-sub" {
				t.Errorf("the victim's link changed to %q", got.SSOLinkSubject)
			}
			assertNoTokenInLog(t, p, res.log)
		})
	}
}

// Subjects are compared exactly: one differing only in case is another
// identity.
func TestOIDCSubjectMatchingIsCaseSensitive(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	u := mustCreateUser(t, s, "u@example.com")
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "Alice"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "alice"}
	expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_linked")
}

// A linked account whose email changes at the provider still signs in, as
// itself — even when the new address belongs to another CaddyUI account.
func TestOIDCLinkedAccountWhoseEmailChangedStillSignsIn(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	a := mustCreateUser(t, s, "old@example.com")
	b := mustCreateUser(t, s, "other@example.com")
	p.claims = map[string]any{"email": "old@example.com", "email_verified": true, "sub": "sub-A"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), a)

	p.claims = map[string]any{"email": "new@example.com", "email_verified": true, "sub": "sub-A"}
	res := ssoSignIn(t, s, p)
	expectSignedInAs(t, s, res, a)
	if !strings.Contains(res.log, `the provider now reports the email "new@example.com"`) {
		t.Errorf("email change not logged:\n%s", res.log)
	}
	if got := reloadUser(t, s, a.ID); got.Email != "old@example.com" {
		t.Errorf("the account's CaddyUI email changed to %q", got.Email)
	}

	// The provider now reports b's address for a's identity: still a.
	p.claims = map[string]any{"email": "other@example.com", "email_verified": true, "sub": "sub-A"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), a)
	if got := reloadUser(t, s, b.ID); got.SSOLinked() {
		t.Error("another account was linked by a linked identity's new email")
	}
}

// The link changes which account a verified identity maps to, never whether
// the default policy accepts it: a linked identity with an unverified email
// is still refused under the strict policy, and an allowed-domain list still
// applies to the email the provider reports now.
func TestOIDCLinkDoesNotBypassTheGates(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	u := mustCreateUser(t, s, "u@example.com")
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "sub-A"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), u)

	p.claims = map[string]any{"email": "u@example.com", "email_verified": false, "sub": "sub-A"}
	expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_email")

	_ = models.SetSetting(s.DB, settingOIDCAllowedDomains, "example.com")
	p.claims = map[string]any{"email": "u@elsewhere.test", "email_verified": true, "sub": "sub-A"}
	expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_domain")
}

// An administrator can unlink; the next sign-in is matched by email again
// and linked to the identity that made it.
func TestOIDCUnlinkedAccountRelinksOnNextSignIn(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	u := mustCreateUser(t, s, "u@example.com")
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "old-app-sub"}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "new-app-sub"}
	expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_linked")

	if err := models.UnlinkUserSSO(s.DB, u.ID); err != nil {
		t.Fatal(err)
	}
	expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
	if got := reloadUser(t, s, u.ID); got.SSOLinkSubject != "new-app-sub" {
		t.Errorf("relinked to %q, want new-app-sub", got.SSOLinkSubject)
	}
}

// OIDC requires sub, but a token without one is not refused outright under
// the default policy: it signs in by verified email as before, unlinked. It
// can never sign in to a linked account, and the existing-accounts policy,
// which depends on the link, refuses it.
func TestOIDCTokenWithoutSubject(t *testing.T) {
	t.Run("strict, unlinked account: signs in, not linked", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		u := mustCreateUser(t, s, "u@example.com")
		p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": ""}
		res := ssoSignIn(t, s, p)
		expectSignedInAs(t, s, res, u)
		if reloadUser(t, s, u.ID).SSOLinked() {
			t.Error("linked to an empty subject")
		}
		if !strings.Contains(res.log, "no sub claim") {
			t.Errorf("missing sub not logged:\n%s", res.log)
		}
	})
	t.Run("strict, linked account: refused", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		u := mustCreateUser(t, s, "u@example.com")
		p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "sub-A"}
		expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
		p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": ""}
		expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_linked")
	})
	t.Run("existing-accounts, unverified email: refused", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		mustCreateUser(t, s, "u@example.com")
		p.claims = map[string]any{"email": "u@example.com", "sub": ""}
		expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_email")
	})
	t.Run("strict, auto-create: created, not linked", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")
		p.claims = map[string]any{"email": "new@example.com", "email_verified": true, "sub": ""}
		res := ssoSignIn(t, s, p)
		u, err := models.GetUserByEmail(s.DB, "new@example.com")
		if err != nil {
			t.Fatal(err)
		}
		expectSignedInAs(t, s, res, u)
		if u.SSOLinked() {
			t.Error("linked to an empty subject")
		}
	})
}

// --- the claim policy ---------------------------------------------------------

func TestOIDCClaimPolicy(t *testing.T) {
	cases := []struct {
		name   string
		claim  string
		value  string
		claims map[string]any
		want   string
	}{
		{"boolean true", "mailbox_verified", "true", map[string]any{"mailbox_verified": true}, "/"},
		{"string true", "mailbox_verified", "true", map[string]any{"mailbox_verified": "true"}, "/"},
		{"boolean false", "mailbox_verified", "true", map[string]any{"mailbox_verified": false}, "/login?error=sso_email"},
		{"string false", "mailbox_verified", "true", map[string]any{"mailbox_verified": "false"}, "/login?error=sso_email"},
		{"string True (case)", "mailbox_verified", "true", map[string]any{"mailbox_verified": "True"}, "/login?error=sso_email"},
		{"string with space", "mailbox_verified", "true", map[string]any{"mailbox_verified": "true "}, "/login?error=sso_email"},
		{"number 1", "mailbox_verified", "true", map[string]any{"mailbox_verified": 1}, "/login?error=sso_email"},
		{"array", "mailbox_verified", "true", map[string]any{"mailbox_verified": []any{"true"}}, "/login?error=sso_email"},
		{"object", "mailbox_verified", "true", map[string]any{"mailbox_verified": map[string]any{"v": true}}, "/login?error=sso_email"},
		{"null", "mailbox_verified", "true", map[string]any{"mailbox_verified": nil}, "/login?error=sso_email"},
		{"missing", "mailbox_verified", "true", map[string]any{}, "/login?error=sso_email"},
		// The claim replaces email_verified: email_verified=true alone is
		// not the configured proof.
		{"email_verified true but no claim", "mailbox_verified", "true", map[string]any{"email_verified": true}, "/login?error=sso_email"},
		// The reporter's case: an IdP sending email_verified as a string. The
		// default refuses it; naming it here accepts it, explicitly.
		{"email_verified as string, named", "email_verified", "true", map[string]any{"email_verified": "true"}, "/"},
		{"custom string value", "https://example.com/claims/mailbox", "owner", map[string]any{"https://example.com/claims/mailbox": "owner"}, "/"},
		{"custom string value, boolean sent", "https://example.com/claims/mailbox", "owner", map[string]any{"https://example.com/claims/mailbox": true}, "/login?error=sso_email"},
		// A hand-edited database with an unusable claim fails closed.
		{"misconfigured: reserved claim", "email", "u@example.com", map[string]any{"email_verified": true}, "/login?error=sso_email"},
		{"misconfigured: reserved claim, other case", "Preferred_Username", "u", map[string]any{"Preferred_Username": "u"}, "/login?error=sso_email"},
		{"misconfigured: xms_edov", "xms_edov", "true", map[string]any{"xms_edov": true}, "/login?error=sso_email"},
		{"misconfigured: value false", "unverified_flag", "false", map[string]any{"unverified_flag": false}, "/login?error=sso_email"},
		{"misconfigured: empty value", "mailbox_verified", "", map[string]any{"mailbox_verified": true}, "/login?error=sso_email"},
	}
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetOIDCTestState(t, s)
			p.idToken = ""
			p.claims = map[string]any{"email": "u@example.com"}
			for k, v := range c.claims {
				p.claims[k] = v
			}
			setOIDCPolicy(t, s, oidcPolicyClaim, c.claim, c.value)
			u := mustCreateUser(t, s, "u@example.com")
			res := ssoSignIn(t, s, p)
			if c.want == "/" {
				expectSignedInAs(t, s, res, u)
				if !reloadUser(t, s, u.ID).SSOLinked() {
					t.Error("not linked")
				}
				if !strings.Contains(res.log, "(email verified by the configured claim)") {
					t.Errorf("link reason not logged:\n%s", res.log)
				}
				return
			}
			expectRefused(t, s, res, c.want)
			// Refused at the verification gate, not by a later backstop.
			if !strings.Contains(res.log, `oidc: rejecting sign-in: email "u@example.com" is not verified: `) {
				t.Errorf("not refused at the verification gate:\n%s", res.log)
			}
			if !strings.Contains(res.log, `[verification policy: claim "`+c.claim+`" = "`+c.value+`"]`) {
				t.Errorf("refusal does not name the policy:\n%s", res.log)
			}
			assertNoTokenInLog(t, p, res.log)
		})
	}
}

// The claim policy is the administrator's chosen proof of verification, so
// it also governs auto-create.
func TestOIDCClaimPolicyAutoCreate(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	setOIDCPolicy(t, s, oidcPolicyClaim, "mailbox_verified", "true")
	_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")

	p.claims = map[string]any{"email": "nope@example.com", "mailbox_verified": false}
	expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_email")
	if u, _ := models.GetUserByEmail(s.DB, "nope@example.com"); u != nil {
		t.Fatal("account created without the configured claim")
	}

	p.claims = map[string]any{"email": "new@example.com", "mailbox_verified": true, "sub": "sub-new"}
	res := ssoSignIn(t, s, p)
	u, err := models.GetUserByEmail(s.DB, "new@example.com")
	if err != nil {
		t.Fatalf("not created: %v\n%s", err, res.log)
	}
	expectSignedInAs(t, s, res, u)
	if u.SSOLinkSubject != "sub-new" {
		t.Errorf("created account not linked: %+v", u)
	}
}

// --- the existing-accounts policy --------------------------------------------

func TestOIDCExistingAccountsPolicy(t *testing.T) {
	t.Run("unverified email signs in to an existing unlinked account and links it", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		u := mustCreateUser(t, s, "u@example.com")
		p.claims = map[string]any{"email": "u@example.com", "sub": "entra-sub"}
		res := ssoSignIn(t, s, p)
		expectSignedInAs(t, s, res, u)
		if got := reloadUser(t, s, u.ID); got.SSOLinkSubject != "entra-sub" {
			t.Fatalf("not linked: %+v", got)
		}
		if !strings.Contains(res.log, "unverified email trusted for an existing account (the ID token has no email_verified claim)") {
			t.Errorf("link reason not logged:\n%s", res.log)
		}
		var detail string
		if err := s.DB.QueryRow(`SELECT detail FROM activity_log WHERE action = 'sso_link'`).Scan(&detail); err != nil || !strings.Contains(detail, "unverified email") {
			t.Errorf("Activity Log does not record the unverified link: %q %v", detail, err)
		}
	})
	for _, c := range []struct {
		name   string
		claims map[string]any
	}{
		{"email_verified missing", map[string]any{"email": "new@example.com"}},
		{"email_verified false", map[string]any{"email": "new@example.com", "email_verified": false}},
		{"email_verified string true", map[string]any{"email": "new@example.com", "email_verified": "true"}},
	} {
		t.Run("auto-create still needs email_verified=true: "+c.name, func(t *testing.T) {
			p := newFakeIdP(t)
			s := oidcCallbackTestServer(t, p.srv.URL)
			setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
			_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")
			p.claims = c.claims
			res := ssoSignIn(t, s, p)
			expectRefused(t, s, res, "/login?error=sso_email")
			if u, _ := models.GetUserByEmail(s.DB, "new@example.com"); u != nil {
				t.Fatal("an account was created from an unverified email")
			}
			if !strings.Contains(res.log, "creating one needs email_verified=true even under this policy") {
				t.Errorf("refusal not explained:\n%s", res.log)
			}
		})
	}
	t.Run("auto-create with email_verified=true creates and links", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		_ = models.SetSetting(s.DB, settingOIDCAutoCreate, "1")
		p.claims = map[string]any{"email": "new@example.com", "email_verified": true, "sub": "s1"}
		res := ssoSignIn(t, s, p)
		u, err := models.GetUserByEmail(s.DB, "new@example.com")
		if err != nil {
			t.Fatal(err)
		}
		expectSignedInAs(t, s, res, u)
		if u.SSOLinkSubject != "s1" {
			t.Error("not linked")
		}
	})
	t.Run("no account, auto-create off", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		p.claims = map[string]any{"email": "nobody@example.com"}
		expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_nouser")
	})
	t.Run("a linked account's own identity signs in without email_verified", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		u := mustCreateUser(t, s, "u@example.com")
		p.claims = map[string]any{"email": "u@example.com", "sub": "s1"}
		expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
		p.claims = map[string]any{"email": "renamed@example.com", "sub": "s1"}
		expectSignedInAs(t, s, ssoSignIn(t, s, p), u)
	})
	t.Run("still needs an email", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		mustCreateUser(t, s, "u@example.com")
		p.claims = map[string]any{"sub": "s1"}
		res := ssoSignIn(t, s, p)
		expectRefused(t, s, res, "/login?error=sso_email")
		if !strings.Contains(res.log, "the ID token has no email claim") {
			t.Errorf("refusal not explained:\n%s", res.log)
		}
	})
	t.Run("allowed domains still apply", func(t *testing.T) {
		p := newFakeIdP(t)
		s := oidcCallbackTestServer(t, p.srv.URL)
		setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
		_ = models.SetSetting(s.DB, settingOIDCAllowedDomains, "example.org")
		mustCreateUser(t, s, "u@example.com")
		p.claims = map[string]any{"email": "u@example.com", "sub": "s1"}
		expectRefused(t, s, ssoSignIn(t, s, p), "/login?error=sso_domain")
	})
}

// A malformed email claim still fails the decode under the lenient policies.
func TestOIDCLenientPoliciesStillRequireAStringEmail(t *testing.T) {
	for _, pol := range []string{oidcPolicyClaim, oidcPolicyExisting} {
		t.Run(pol, func(t *testing.T) {
			p := newFakeIdP(t)
			s := oidcCallbackTestServer(t, p.srv.URL)
			setOIDCPolicy(t, s, pol, "mailbox_verified", "true")
			mustCreateUser(t, s, "u@example.com")
			p.claims = map[string]any{"email": []any{"u@example.com"}, "mailbox_verified": true}
			res := ssoSignIn(t, s, p)
			expectRefused(t, s, res, "/login?error=sso")
			if !strings.Contains(res.log, `claim "email" is a JSON array`) {
				t.Errorf("decode failure not explained:\n%s", res.log)
			}
		})
	}
}

// --- the second factor gates the link -----------------------------------------

// A first-time link waits for the account's TOTP. Someone who fails it —
// under the existing-accounts policy, anyone who can set the email at the
// provider — must not leave the account linked to their identity.
func TestOIDCLinkWaitsForTOTP(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	setOIDCPolicy(t, s, oidcPolicyExisting, "", "")
	u := mustCreateUser(t, s, "u@example.com")
	key, err := totplib.Generate(totplib.GenerateOpts{Issuer: "CaddyUI", AccountName: "u@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.SetUserTOTP(s.DB, u.ID, key.Secret(), true); err != nil {
		t.Fatal(err)
	}

	var linkCookie *http.Cookie
	totpPost := func(tok, code string) *httptest.ResponseRecorder {
		return postTOTP(s, tok, code, linkCookie)
	}
	pendingToken := func(res ssoResult) string {
		t.Helper()
		if !strings.HasPrefix(res.loc, "/login/totp?t=") {
			t.Fatalf("redirect = %q, want the TOTP challenge; log:\n%s", res.loc, res.log)
		}
		return strings.TrimPrefix(res.loc, "/login/totp?t=")
	}

	// The attacker's identity: wrong codes until the token is spent.
	p.claims = map[string]any{"email": "u@example.com", "sub": "attacker"}
	res := ssoSignIn(t, s, p)
	tok := pendingToken(res)
	linkCookie = ssoLinkCookie(t, res.rec)
	if reloadUser(t, s, u.ID).SSOLinked() {
		t.Fatal("linked before the second factor")
	}
	for i := 0; i < maxTOTPAttemptsPerToken; i++ {
		totpPost(tok, "000000")
	}
	if reloadUser(t, s, u.ID).SSOLinked() {
		t.Fatal("linked although the second factor failed")
	}
	if _, ok := s.pendingSSOLink.Load(tok); ok {
		t.Error("the pending link outlived its spent token")
	}

	// The owner's identity: the right code links, then signs in.
	p.claims = map[string]any{"email": "u@example.com", "sub": "owner"}
	res = ssoSignIn(t, s, p)
	tok = pendingToken(res)
	linkCookie = ssoLinkCookie(t, res.rec)
	code, err := totplib.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := totpPost(tok, code)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("TOTP verify: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if got := reloadUser(t, s, u.ID); got.SSOLinkSubject != "owner" {
		t.Fatalf("linked to %q after the second factor, want owner", got.SSOLinkSubject)
	}
}

// If the account was linked to another identity while the second factor was
// pending, the pending sign-in is refused rather than relinking.
func TestOIDCPendingLinkLosesARace(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	u := mustCreateUser(t, s, "u@example.com")
	key, _ := totplib.Generate(totplib.GenerateOpts{Issuer: "CaddyUI", AccountName: "u@example.com"})
	_ = models.SetUserTOTP(s.DB, u.ID, key.Secret(), true)
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "first"}
	res := ssoSignIn(t, s, p)
	tok := strings.TrimPrefix(res.loc, "/login/totp?t=")
	cookie := ssoLinkCookie(t, res.rec)
	if err := models.LinkUserSSO(s.DB, u.ID, models.SSOIdentity{Issuer: p.srv.URL, Subject: "second"}, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	code, _ := totplib.GenerateCode(key.Secret(), time.Now())
	rec := postTOTP(s, tok, code, cookie)
	if rec.Header().Get("Location") != "/login?error=sso_linked" {
		t.Fatalf("redirect = %q, want /login?error=sso_linked", rec.Header().Get("Location"))
	}
	if sessionUser(t, s, rec) != nil {
		t.Fatal("session issued")
	}
	if got := reloadUser(t, s, u.ID); got.SSOLinkSubject != "second" {
		t.Errorf("link overwritten: %q", got.SSOLinkSubject)
	}
}

// Whatever makes the link fail at the last moment (here a trigger standing
// in for a concurrent sign-in that linked the account first), the sign-in
// is refused rather than completed unlinked.
func TestOIDCLinkFailureRefusesTheSignIn(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	u := mustCreateUser(t, s, "u@example.com")
	if _, err := s.DB.Exec(`CREATE TRIGGER refuse_link BEFORE UPDATE OF sso_link_key ON users
		WHEN NEW.sso_link_key IS NOT NULL BEGIN SELECT RAISE(ABORT, 'simulated link failure'); END`); err != nil {
		t.Fatal(err)
	}
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "s1"}
	res := ssoSignIn(t, s, p)
	expectRefused(t, s, res, "/login?error=sso")
	if !strings.Contains(res.log, "could not link the account") {
		t.Errorf("link failure not logged:\n%s", res.log)
	}
	if reloadUser(t, s, u.ID).SSOLinked() {
		t.Error("linked despite the failure")
	}
}

// resolveOIDCAccount must refuse an unverified email on its own under the
// strict and claim policies, not only rely on the gate in front of it.
func TestResolveOIDCAccountBackstopRefusesUnverifiedEmail(t *testing.T) {
	s := oidcCallbackTestServer(t, "https://idp.example.test")
	mustCreateUser(t, s, "u@example.com")
	for _, pol := range []oidcVerificationPolicy{{Mode: oidcPolicyStrict}, {Mode: oidcPolicyClaim, Claim: "mailbox_verified", Value: "true"}} {
		cfg := s.oidcConfig()
		cfg.Policy = pol
		cfg.AutoCreate = true
		for _, email := range []string{"u@example.com", "new@example.com"} {
			id := &oidcIdentity{Email: email, Reason: "not verified"}
			id.Issuer, id.Subject = "https://idp.example.test", "s1"
			req := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback", nil)
			u, link, code := s.resolveOIDCAccount(req, cfg, id, nil, func(string, ...any) {})
			if u != nil || link != nil || code != "sso_email" {
				t.Errorf("%s, %s: got account=%v link=%v code=%q, want a refusal", pol.Mode, email, u, link, code)
			}
		}
	}
	if u, _ := models.GetUserByEmail(s.DB, "new@example.com"); u != nil {
		t.Error("an account was created from an unverified email")
	}
}

// After the configured issuer changes, accounts linked at the old one fail
// closed, and the log and Activity Log say the issuer is why.
func TestOIDCIssuerChangeFailsClosedAndSaysWhy(t *testing.T) {
	p := newFakeIdP(t)
	s := oidcCallbackTestServer(t, p.srv.URL)
	u := mustCreateUser(t, s, "u@example.com")
	if err := models.LinkUserSSO(s.DB, u.ID, models.SSOIdentity{Issuer: "https://old-idp.example", Subject: "s1"}, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	p.claims = map[string]any{"email": "u@example.com", "email_verified": true, "sub": "s1"}
	res := ssoSignIn(t, s, p)
	expectRefused(t, s, res, "/login?error=sso_linked")
	if !strings.Contains(res.log, "the configured issuer has changed since") {
		t.Errorf("log does not explain the issuer change:\n%s", res.log)
	}
	var detail string
	if err := s.DB.QueryRow(`SELECT detail FROM activity_log WHERE action = 'login_fail_sso'`).Scan(&detail); err != nil || !strings.Contains(detail, "linked at another issuer (https://old-idp.example)") {
		t.Errorf("Activity Log detail = %q (%v)", detail, err)
	}
}
