// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #158: unit coverage for the verification policy, plus the settings
// page, the Activity Log entries and the Users page that go with it.

func TestOIDCClaimMatchesBooleanVersusString(t *testing.T) {
	cases := []struct {
		raw, want string
		match     bool
	}{
		{`true`, "true", true},
		{`"true"`, "true", true},
		{`false`, "false", true},
		{`"false"`, "false", true},
		{`false`, "true", false},
		{`true`, "false", false},
		{`"false"`, "true", false},
		{`"True"`, "true", false},
		{`"TRUE"`, "true", false},
		{`"true "`, "true", false},
		{`" true"`, "true", false},
		{`"1"`, "true", false},
		{`1`, "true", false},
		{`1`, "1", false}, // numbers never match, even "1"
		{`0`, "false", false},
		{`null`, "true", false},
		{`null`, "null", false},
		{`["true"]`, "true", false},
		{`[true]`, "true", false},
		{`{"v":true}`, "true", false},
		{`""`, "true", false},
		{`"yes"`, "yes", true},
		{`true`, "yes", false}, // a boolean matches only "true"/"false"
		{`"owner"`, "owner", true},
		{` true `, "true", true}, // surrounding JSON whitespace is not part of the value
	}
	for _, c := range cases {
		got, why := oidcClaimMatches("c", json.RawMessage(c.raw), c.want)
		if got != c.match {
			t.Errorf("claim %s against %q: match=%v, want %v (%s)", c.raw, c.want, got, c.match, why)
		}
		if !got && why == "" {
			t.Errorf("claim %s against %q: no explanation for the refusal", c.raw, c.want)
		}
	}
}

// claimVerified looks the claim up by its exact name only. (The callback
// also refuses tokens with case variants of the claim; this is the second
// line of defence.)
func TestOIDCClaimVerifiedUsesTheExactClaimName(t *testing.T) {
	pol := oidcVerificationPolicy{Mode: oidcPolicyClaim, Claim: "mailbox_verified", Value: "true"}
	for _, key := range []string{"MAILBOX_VERIFIED", "Mailbox_Verified", "mailbox_verifieD"} {
		if ok, _ := pol.claimVerified(map[string]json.RawMessage{key: json.RawMessage(`true`)}); ok {
			t.Errorf("claim %q accepted for %q", key, pol.Claim)
		}
	}
	if ok, why := pol.claimVerified(map[string]json.RawMessage{"mailbox_verified": json.RawMessage(`true`)}); !ok {
		t.Errorf("exact claim refused: %s", why)
	}
}

func TestOIDCClaimMismatchExplainsTypeAndQuotesShortStringsOnly(t *testing.T) {
	_, why := oidcClaimMatches("xms_edov", json.RawMessage(`"True"`), "true")
	if !strings.Contains(why, `claim "xms_edov" is the JSON string "True", not "true"`) {
		t.Errorf("got %q", why)
	}
	long := strings.Repeat("x", 65)
	_, why = oidcClaimMatches("c", json.RawMessage(`"`+long+`"`), "true")
	if strings.Contains(why, long) || !strings.Contains(why, "65 bytes") {
		t.Errorf("a long string value was quoted into the log: %q", why)
	}
	_, why = oidcClaimMatches("c", json.RawMessage(`1`), "true")
	if !strings.Contains(why, "JSON number; only a string or a boolean can match") {
		t.Errorf("got %q", why)
	}
}

func TestParseOIDCVerificationPolicyFailsSafe(t *testing.T) {
	cases := []struct {
		mode, want string
	}{
		{"", oidcPolicyStrict},
		{"strict", oidcPolicyStrict},
		{"bogus", oidcPolicyStrict},
		{"existing-accounts", oidcPolicyStrict},
		{"claim", oidcPolicyClaim},
		{" CLAIM ", oidcPolicyClaim},
		{"existing", oidcPolicyExisting},
	}
	for _, c := range cases {
		if got := parseOIDCVerificationPolicy(c.mode, " xms_edov ", " true ").Mode; got != c.want {
			t.Errorf("mode %q parsed as %q, want %q", c.mode, got, c.want)
		}
	}
	p := parseOIDCVerificationPolicy("claim", " xms_edov ", " true ")
	if p.Claim != "xms_edov" || p.Value != "true" {
		t.Errorf("claim policy not trimmed: %+v", p)
	}
	if p := parseOIDCVerificationPolicy("strict", "xms_edov", "true"); p.Claim != "" || p.Value != "" {
		t.Errorf("a stored claim leaked into the strict policy: %+v", p)
	}
}

func TestValidateOIDCVerificationClaim(t *testing.T) {
	ok := []struct{ name, value string }{
		{"mailbox_verified", "true"},
		{"email_verified", "true"},
		{"https://example.com/claims/mailbox_owner", "yes"},
		{"verified", "a value with spaces"},
	}
	for _, c := range ok {
		if err := validateOIDCVerificationClaim(c.name, c.value); err != nil {
			t.Errorf("%q=%q refused: %v", c.name, c.value, err)
		}
	}
	bad := []struct{ name, value string }{
		{"", "true"},
		{"mailbox_verified", ""},
		{"xms_edov", "true"},
		{"XMS_EDOV", "true"},
		{"Email_Verified", "true"},
		{"EMAIL", "x"},
		{"Sub", "x"},
		{"given_name", "x"},
		{"phone_number_verified", "true"},
		{"upn", "x"},
		{"unique_name", "x"},
		{"oid", "x"},
		{"tid", "x"},
		{"groups", "x"},
		{"Roles", "x"},
		{"mailbox_verified", "false"},
		{"mailbox_verified", "FALSE"},
		{"email", "u@example.com"},
		{"sub", "x"},
		{"iss", "x"},
		{"name", "x"},
		{"preferred_username", "x"},
		{"has space", "true"},
		{"tab\tname", "true"},
		{"newline\nname", "true"},
		{"ünicode", "true"},
		{strings.Repeat("a", 129), "true"},
		{"mailbox_verified", strings.Repeat("a", 257)},
		{"mailbox_verified", "line\nbreak"},
		{"mailbox_verified", "del\x7f"},
	}
	for _, c := range bad {
		if err := validateOIDCVerificationClaim(c.name, c.value); err == nil {
			t.Errorf("%q=%q accepted", c.name, c.value)
		}
	}
	// xms_edov gets its own explanation, pointing Entra administrators at
	// the policy meant for them.
	if err := validateOIDCVerificationClaim("Xms_Edov", "true"); err == nil || !strings.Contains(err.Error(), "domain") || !strings.Contains(err.Error(), "existing accounts only") {
		t.Errorf("xms_edov refusal does not explain itself: %v", err)
	}
}

func TestOIDCVerificationPolicyFromForm(t *testing.T) {
	form := func(v url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_ = r.ParseForm()
		return r
	}
	if p, err := oidcVerificationPolicyFromForm(form(url.Values{})); err != nil || p.Mode != oidcPolicyStrict || p.storedMode() != "" {
		t.Errorf("missing field: %+v %v, want the strict default stored as \"\"", p, err)
	}
	if _, err := oidcVerificationPolicyFromForm(form(url.Values{"oidc_verification_policy": {"trust-everyone"}})); err == nil {
		t.Error("an unknown policy was accepted")
	}
	if _, err := oidcVerificationPolicyFromForm(form(url.Values{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {"email"}, "oidc_verification_value": {"x"}})); err == nil {
		t.Error("a claim policy naming the email claim was accepted")
	}
	if _, err := oidcVerificationPolicyFromForm(form(url.Values{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {"mailbox_verified"}})); err == nil {
		t.Error("a claim policy without a value was accepted")
	}
	p, err := oidcVerificationPolicyFromForm(form(url.Values{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {" mailbox_verified "}, "oidc_verification_value": {" true "}}))
	if err != nil || p.Mode != oidcPolicyClaim || p.Claim != "mailbox_verified" || p.Value != "true" {
		t.Errorf("valid claim policy: %+v %v", p, err)
	}
	// The claim fields are only validated when the claim policy is chosen.
	if p, err := oidcVerificationPolicyFromForm(form(url.Values{"oidc_verification_policy": {"existing"}, "oidc_verification_claim": {"email"}})); err != nil || p.Mode != oidcPolicyExisting {
		t.Errorf("existing policy with a leftover claim: %+v %v", p, err)
	}
}

func TestSSOLinkKeyIsExactAndUnambiguous(t *testing.T) {
	k := models.SSOLinkKey("https://idp.example", "abc")
	if len(k) != 64 || strings.ToLower(k) != k {
		t.Fatalf("key %q is not lowercase hex SHA-256", k)
	}
	if k != models.SSOLinkKey("https://idp.example", "abc") {
		t.Error("key is not deterministic")
	}
	for _, other := range [][2]string{
		{"https://idp.example", "ABC"},
		{"https://idp.example/", "abc"},
		{"https://other.example", "abc"},
		{"https://idp.example\",\"abc", ""},
		{"https://idp.exampleabc", ""},
		{"https://idp.example", "abc "},
		{"https://idp.examplea", "bc"}, // plain concatenation would collide
		{"https://idp.exampleab", "c"},
	} {
		if models.SSOLinkKey(other[0], other[1]) == k {
			t.Errorf("%q collides with (https://idp.example, abc)", other)
		}
	}
	if models.SSOLinkKey("", "abc") != "" || models.SSOLinkKey("https://idp.example", "") != "" {
		t.Error("an empty issuer or subject produced a key")
	}
}

// --- settings page and Activity Log -----------------------------------------

func postSecuritySettings(t *testing.T, e *secEnv, who string, v url.Values) *httptest.ResponseRecorder {
	t.Helper()
	v.Set("settings_section", "security")
	return e.do(t, who, http.MethodPost, "/settings", v)
}

func TestOIDCPolicyChangesAreAuditedAndValidated(t *testing.T) {
	e := newSecEnv(t)
	count := func() int {
		var n int
		_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'sso_policy_update'`).Scan(&n)
		return n
	}
	stored := func() string { return mustGetSetting(e.db, settingOIDCVerificationPolicy) }

	// Saving the page without changing the policy logs nothing.
	if rec := postSecuritySettings(t, e, "admin", url.Values{}); rec.Code != http.StatusSeeOther && rec.Code != http.StatusOK {
		t.Fatalf("save: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if count() != 0 {
		t.Fatal("an unchanged policy was logged as a change")
	}

	rec := postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"existing"}})
	if rec.Code >= 400 {
		t.Fatalf("save: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if stored() != oidcPolicyExisting || count() != 1 {
		t.Fatalf("policy=%q entries=%d after choosing existing", stored(), count())
	}
	var actor, detail string
	if err := e.db.QueryRow(`SELECT actor, detail FROM activity_log WHERE action = 'sso_policy_update'`).Scan(&actor, &detail); err != nil {
		t.Fatal(err)
	}
	if actor != "admin@t" || !strings.Contains(detail, "require email_verified=true (default) → trust the provider's email for existing accounts") {
		t.Errorf("entry: actor=%q detail=%q", actor, detail)
	}

	// Same again: no new entry.
	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"existing"}})
	if count() != 1 {
		t.Error("re-saving the same policy was logged as a change")
	}

	// Claim policy: the claim and value are part of the policy.
	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {"mailbox_verified"}, "oidc_verification_value": {"true"}})
	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {"mailbox_verified"}, "oidc_verification_value": {"yes"}})
	if count() != 3 {
		t.Errorf("entries = %d after two claim-policy changes, want 3", count())
	}

	// Invalid input is refused and changes nothing.
	for _, v := range []url.Values{
		{"oidc_verification_policy": {"everyone"}},
		{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {"email"}, "oidc_verification_value": {"x"}},
		{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {""}, "oidc_verification_value": {"true"}},
	} {
		if rec := postSecuritySettings(t, e, "admin", v); rec.Code != http.StatusBadRequest {
			t.Errorf("%v: HTTP %d, want 400", v, rec.Code)
		}
	}
	if stored() != oidcPolicyClaim || mustGetSetting(e.db, settingOIDCVerificationValue) != "yes" || count() != 3 {
		t.Errorf("a refused save changed the policy: %q value=%q entries=%d", stored(), mustGetSetting(e.db, settingOIDCVerificationValue), count())
	}

	// Back to the default, which is stored as "".
	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"strict"}})
	if stored() != "" || count() != 4 {
		t.Errorf("policy=%q entries=%d after returning to strict", stored(), count())
	}

	// A different settings page does not touch the policy.
	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"existing"}})
	e.do(t, "admin", http.MethodPost, "/settings", url.Values{"settings_section": {"general"}})
	if stored() != oidcPolicyExisting {
		t.Errorf("saving General changed the policy to %q", stored())
	}
}

// Only administrators can change the policy, read its Activity Log entries,
// or unlink an account.
func TestOIDCPolicyAndUnlinkAreAdminOnly(t *testing.T) {
	e := newSecEnv(t)
	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"existing"}})
	if err := models.LinkUserSSO(e.db, e.ids["alice"], models.SSOIdentity{Issuer: "https://idp.example", Subject: "alice-sub"}, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"alice", "viewer"} {
		if rec := postSecuritySettings(t, e, who, url.Values{"oidc_verification_policy": {"strict"}}); rec.Code != http.StatusForbidden {
			t.Errorf("%s saving settings: HTTP %d, want 403", who, rec.Code)
		}
		if rec := e.do(t, who, http.MethodPost, "/users/"+strconv.FormatInt(e.ids["alice"], 10)+"/sso-unlink", url.Values{}); rec.Code != http.StatusForbidden {
			t.Errorf("%s unlinking: HTTP %d, want 403", who, rec.Code)
		}
		page := e.do(t, who, http.MethodGet, "/activity", nil).Body.String()
		if strings.Contains(page, "sso_policy_update") {
			t.Errorf("%s can see the policy change in the Activity Log", who)
		}
	}
	if mustGetSetting(e.db, settingOIDCVerificationPolicy) != oidcPolicyExisting {
		t.Error("a non-admin changed the policy")
	}
	if u, _ := models.GetUserByID(e.db, e.ids["alice"]); !u.SSOLinked() {
		t.Error("a non-admin unlinked an account")
	}
	if page := e.do(t, "admin", http.MethodGet, "/activity", nil).Body.String(); !strings.Contains(page, "sso_policy_update") {
		t.Error("the admin cannot see the policy change in the Activity Log")
	}
}

func TestOIDCPolicySettingsRender(t *testing.T) {
	e := newSecEnv(t)
	en := translations().Catalog("en")
	check := func(want ...string) {
		t.Helper()
		rec := e.do(t, "admin", http.MethodGet, "/settings/security", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("security settings: HTTP %d", rec.Code)
		}
		body := rec.Body.String()
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("security settings page lacks %q", w)
			}
		}
	}
	// Default: strict checked; every option and its warning on the page.
	check(
		`name="oidc_verification_policy" value="strict" checked`,
		`name="oidc_verification_policy" value="claim" `,
		`name="oidc_verification_policy" value="existing" `,
		`name="oidc_verification_claim"`,
		`name="oidc_verification_value"`,
		html.EscapeString(en["settings.security.oidc.policy.existing_warning"]),
		html.EscapeString(en["settings.security.oidc.policy.claim_warning"]),
		html.EscapeString(en["settings.security.oidc.policy.entra"]),
		html.EscapeString(en["settings.security.oidc.policy.linking"]),
	)
	for _, w := range []string{"user.mail", "xms_edov", "domain"} {
		if !strings.Contains(en["settings.security.oidc.policy.entra"]+en["settings.security.oidc.policy.claim_warning"], w) {
			t.Errorf("the Entra guidance does not mention %q", w)
		}
	}
	for _, w := range []string{"Impersonation", "not-yet-linked", "cannot choose or change their own email"} {
		if !strings.Contains(en["settings.security.oidc.policy.existing_warning_title"]+" "+en["settings.security.oidc.policy.existing_warning"], w) {
			t.Errorf("the existing-accounts warning does not say %q", w)
		}
	}
	// Round 2 of review: the guidance names the administrator exclusion,
	// Entra guests, the TOTP lockout and that switching back does not unlink.
	for k, ws := range map[string][]string{
		"settings.security.oidc.policy.existing_help":   {"Administrator accounts", "pending administrator invitations"},
		"settings.security.oidc.policy.entra":           {"Guest (B2B)", "invite guests", "the address the inviter typed"},
		"settings.security.oidc.policy.existing_totp":   {"two-factor prompt", "lock it out", "sign in through SSO once"},
		"settings.security.oidc.policy.existing_revert": {"does not unlink", "Linked from an unverified email"},
	} {
		for _, w := range ws {
			if !strings.Contains(en[k], w) {
				t.Errorf("%s does not say %q", k, w)
			}
		}
	}
	check(html.EscapeString(en["settings.security.oidc.policy.existing_totp"]), html.EscapeString(en["settings.security.oidc.policy.existing_revert"]))

	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"claim"}, "oidc_verification_claim": {"mailbox_verified"}, "oidc_verification_value": {"true"}})
	check(`name="oidc_verification_policy" value="claim" checked`, `value="mailbox_verified"`, `value="true"`)
	postSecuritySettings(t, e, "admin", url.Values{"oidc_verification_policy": {"existing"}})
	check(`name="oidc_verification_policy" value="existing" checked`)
	// An unrecognised stored value renders as the default it acts as.
	_ = models.SetSetting(e.db, settingOIDCVerificationPolicy, "no-such-policy")
	check(`name="oidc_verification_policy" value="strict" checked`)
}

func TestUsersPageShowsAndUnlinksTheSSOIdentity(t *testing.T) {
	e := newSecEnv(t)
	alice := strconv.FormatInt(e.ids["alice"], 10)

	body := e.do(t, "admin", http.MethodGet, "/users/"+alice+"/edit", nil).Body.String()
	if !strings.Contains(body, `data-sso-link="none"`) || strings.Contains(body, "/sso-unlink") {
		t.Error("an unlinked account's page does not say it is not linked, or offers to unlink it")
	}

	id := models.SSOIdentity{Issuer: "https://login.microsoftonline.com/tenant-1/v2.0", Subject: "pairwise-sub-<x>", OID: "11111111-2222-3333-4444-555555555555", TID: "tenant-1"}
	if err := models.LinkUserSSO(e.db, e.ids["alice"], id, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	body = e.do(t, "admin", http.MethodGet, "/users/"+alice+"/edit", nil).Body.String()
	for _, w := range []string{id.Issuer, html.EscapeString(id.Subject), id.OID, `action="/users/` + alice + `/sso-unlink"`} {
		if !strings.Contains(body, w) {
			t.Errorf("linked account's page lacks %q", w)
		}
	}
	if strings.Contains(body, "pairwise-sub-<x>") {
		t.Error("the subject was rendered unescaped")
	}
	if list := e.do(t, "admin", http.MethodGet, "/users", nil).Body.String(); strings.Count(list, "data-sso-linked") != 1 {
		t.Errorf("the Users list shows %d linked badges, want 1", strings.Count(list, "data-sso-linked"))
	}

	rec := e.do(t, "admin", http.MethodPost, "/users/"+alice+"/sso-unlink", url.Values{})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/users/"+alice+"/edit?sso_unlinked=1" {
		t.Fatalf("unlink: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if u, _ := models.GetUserByID(e.db, e.ids["alice"]); u.SSOLinked() || u.SSOLinkSubject != "" || u.SSOLinkOID != "" || u.SSOLinkedAt.Valid {
		t.Errorf("not fully unlinked: %+v", u)
	}
	var actor, target, detail string
	if err := e.db.QueryRow(`SELECT actor, target, detail FROM activity_log WHERE action = 'user_sso_unlink'`).Scan(&actor, &target, &detail); err != nil {
		t.Fatalf("unlink not in the Activity Log: %v", err)
	}
	if actor != "admin@t" || target != "alice@t" || !strings.Contains(detail, "pairwise-sub-<x>") {
		t.Errorf("entry: %q %q %q", actor, target, detail)
	}
	body = e.do(t, "admin", http.MethodGet, "/users/"+alice+"/edit?sso_unlinked=1", nil).Body.String()
	if !strings.Contains(body, html.EscapeString(translations().Catalog("en")["page.users.sso_link.unlinked"])) {
		t.Error("no confirmation after unlinking")
	}
	// Unlinking an unlinked account is a harmless no-op, not a second entry.
	e.do(t, "admin", http.MethodPost, "/users/"+alice+"/sso-unlink", url.Values{})
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'user_sso_unlink'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d unlink entries, want 1", n)
	}
}

func TestLoginPageExplainsALinkedIdentityMismatch(t *testing.T) {
	e := newSecEnv(t)
	for k, v := range map[string]string{
		settingOIDCEnabled: "1", settingOIDCIssuer: "https://idp.example", settingOIDCClientID: "c",
		settingOIDCClientSecret: "s", settingOIDCRedirectURL: "https://caddyui.example/auth/oidc/callback",
	} {
		_ = models.SetSetting(e.db, k, v)
	}
	body := e.do(t, "", http.MethodGet, "/login?error=sso_linked", nil).Body.String()
	if !strings.Contains(body, html.EscapeString(translations().Catalog("en")["login.error.sso_linked"])) {
		t.Error("the login page does not explain sso_linked")
	}
}
