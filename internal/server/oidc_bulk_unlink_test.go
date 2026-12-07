// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/models"
)

const bulkNewIssuer = "https://login.microsoftonline.com/new-tenant/v2.0"
const bulkOldIssuer = "https://login.microsoftonline.com/old-tenant/v2.0"

// bulkEnv: alice linked at the old issuer (verified), bob linked at the
// configured issuer from an unverified email, viewer linked at the
// configured issuer (verified), admin unlinked.
func bulkEnv(t *testing.T) *secEnv {
	t.Helper()
	e := newSecEnv(t)
	if err := models.SetSetting(e.db, settingOIDCIssuer, bulkNewIssuer); err != nil {
		t.Fatal(err)
	}
	link := func(who, iss, sub, how string) {
		if err := models.LinkUserSSO(e.db, e.ids[who], models.SSOIdentity{Issuer: iss, Subject: sub}, how); err != nil {
			t.Fatal(err)
		}
	}
	link("alice", bulkOldIssuer, "sub-alice", models.SSOLinkHowVerifiedEmail)
	link("bob", bulkNewIssuer, "sub-bob", models.SSOLinkHowExistingTrust)
	link("viewer", bulkNewIssuer, "sub-viewer", models.SSOLinkHowClaim)
	return e
}

func linkedIDs(t *testing.T, e *secEnv) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, who := range []string{"admin", "alice", "bob", "viewer"} {
		u, err := models.GetUserByID(e.db, e.ids[who])
		if err != nil {
			t.Fatal(err)
		}
		out[who] = u.SSOLinked()
	}
	return out
}

// previewLinks returns the "link" values the preview page carries.
func previewLinks(t *testing.T, e *secEnv, filter string) []string {
	t.Helper()
	rec := e.do(t, "admin", http.MethodGet, "/users/sso-bulk-unlink?filter="+filter, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview %s: HTTP %d", filter, rec.Code)
	}
	var out []string
	body := rec.Body.String()
	for _, part := range strings.Split(body, `name="link" value="`)[1:] {
		out = append(out, part[:strings.Index(part, `"`)])
	}
	return out
}

func TestSSOBulkUnlinkOtherIssuer(t *testing.T) {
	e := bulkEnv(t)
	body := e.do(t, "admin", http.MethodGet, "/users", nil).Body.String()
	if !strings.Contains(body, "/users/sso-bulk-unlink?filter=other_issuer") || !strings.Contains(body, "/users/sso-bulk-unlink?filter=unverified") {
		t.Error("the Users page does not offer both bulk filters")
	}

	rec := e.do(t, "admin", http.MethodGet, "/users/sso-bulk-unlink?filter=other_issuer", nil)
	page := rec.Body.String()
	if !strings.Contains(page, `data-sso-bulk-count="1"`) || !strings.Contains(page, "alice@t") || strings.Contains(page, "bob@t") || strings.Contains(page, "viewer@t") {
		t.Fatalf("preview lists the wrong accounts:\n%s", page)
	}
	if !linkedIDs(t, e)["alice"] {
		t.Fatal("the preview (GET) unlinked an account")
	}
	links := previewLinks(t, e, "other_issuer")
	// Smuggle bob and viewer in with their real keys: they do not match
	// this filter and must stay linked.
	for _, who := range []string{"bob", "viewer"} {
		u, _ := models.GetUserByID(e.db, e.ids[who])
		links = append(links, strconv.FormatInt(u.ID, 10)+":"+u.SSOLinkKey)
	}
	rec = e.do(t, "admin", http.MethodPost, "/users/sso-bulk-unlink", url.Values{"filter": {"other_issuer"}, "link": links})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/users?sso_bulk_unlinked=1" {
		t.Fatalf("bulk unlink: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	got := linkedIDs(t, e)
	if got["alice"] || !got["bob"] || !got["viewer"] {
		t.Errorf("after other_issuer: %v", got)
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'user_sso_unlink'`).Scan(&n)
	var actor, target, detail string
	if err := e.db.QueryRow(`SELECT actor, target, detail FROM activity_log WHERE action = 'user_sso_unlink'`).Scan(&actor, &target, &detail); err != nil || n != 1 {
		t.Fatalf("audit rows: %d, %v", n, err)
	}
	if actor != "admin@t" || target != "alice@t" || !strings.Contains(detail, "other_issuer") || !strings.Contains(detail, bulkOldIssuer) {
		t.Errorf("audit row: %q %q %q", actor, target, detail)
	}
	if !strings.Contains(e.do(t, "admin", http.MethodGet, "/users?sso_bulk_unlinked=1", nil).Body.String(), "data-sso-bulk-result") {
		t.Error("no confirmation after the bulk unlink")
	}
}

func TestSSOBulkUnlinkUnverified(t *testing.T) {
	e := bulkEnv(t)
	page := e.do(t, "admin", http.MethodGet, "/users/sso-bulk-unlink?filter=unverified", nil).Body.String()
	if !strings.Contains(page, `data-sso-bulk-count="1"`) || !strings.Contains(page, "bob@t") || strings.Contains(page, "alice@t") {
		t.Fatalf("preview lists the wrong accounts:\n%s", page)
	}
	rec := e.do(t, "admin", http.MethodPost, "/users/sso-bulk-unlink", url.Values{"filter": {"unverified"}, "link": previewLinks(t, e, "unverified")})
	if rec.Header().Get("Location") != "/users?sso_bulk_unlinked=1" {
		t.Fatalf("bulk unlink: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	got := linkedIDs(t, e)
	if !got["alice"] || got["bob"] || !got["viewer"] {
		t.Errorf("after unverified: %v", got)
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'user_sso_unlink' AND target = 'bob@t'`).Scan(&n)
	if n != 1 {
		t.Errorf("audit rows for bob: %d", n)
	}
}

// An account that re-linked to another identity between the preview and the
// confirmation is left alone, as is a stale or forged key.
func TestSSOBulkUnlinkStaleLink(t *testing.T) {
	e := bulkEnv(t)
	links := previewLinks(t, e, "other_issuer")
	if err := models.UnlinkUserSSO(e.db, e.ids["alice"]); err != nil {
		t.Fatal(err)
	}
	if err := models.LinkUserSSO(e.db, e.ids["alice"], models.SSOIdentity{Issuer: "https://other.example", Subject: "sub-2"}, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatal(err)
	}
	links = append(links, strconv.FormatInt(e.ids["alice"], 10)+":forged", "junk", ":x")
	rec := e.do(t, "admin", http.MethodPost, "/users/sso-bulk-unlink", url.Values{"filter": {"other_issuer"}, "link": links})
	if rec.Header().Get("Location") != "/users?sso_bulk_unlinked=0" {
		t.Fatalf("bulk unlink: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if !linkedIDs(t, e)["alice"] {
		t.Error("an account re-linked after the preview was unlinked")
	}
}

// No issuer configured: other_issuer would select every linked account, so
// it is refused. Unknown filters are refused too.
func TestSSOBulkUnlinkNoUnlinkAll(t *testing.T) {
	e := bulkEnv(t)
	links := previewLinks(t, e, "other_issuer")
	_ = models.SetSetting(e.db, settingOIDCIssuer, "")
	for _, f := range []string{"other_issuer", "all", ""} {
		if rec := e.do(t, "admin", http.MethodGet, "/users/sso-bulk-unlink?filter="+f, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("GET filter %q: HTTP %d, want 400", f, rec.Code)
		}
		if rec := e.do(t, "admin", http.MethodPost, "/users/sso-bulk-unlink", url.Values{"filter": {f}, "link": links}); rec.Code != http.StatusBadRequest {
			t.Errorf("POST filter %q: HTTP %d, want 400", f, rec.Code)
		}
	}
	if body := e.do(t, "admin", http.MethodGet, "/users", nil).Body.String(); strings.Contains(body, "filter=other_issuer") {
		t.Error("Users page offers other_issuer with no issuer configured")
	}
	if !linkedIDs(t, e)["alice"] {
		t.Error("alice was unlinked")
	}
}

func TestSSOBulkUnlinkAdminOnly(t *testing.T) {
	e := bulkEnv(t)
	links := previewLinks(t, e, "other_issuer")
	for _, who := range []string{"alice", "bob", "viewer"} {
		if rec := e.do(t, who, http.MethodGet, "/users/sso-bulk-unlink?filter=other_issuer", nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s preview: HTTP %d, want 403", who, rec.Code)
		}
		if rec := e.do(t, who, http.MethodPost, "/users/sso-bulk-unlink", url.Values{"filter": {"other_issuer"}, "link": links}); rec.Code != http.StatusForbidden {
			t.Errorf("%s bulk unlink: HTTP %d, want 403", who, rec.Code)
		}
	}
	if !linkedIDs(t, e)["alice"] {
		t.Error("a non-admin bulk-unlinked an account")
	}
}

func TestSSOBulkUnlinkCSRF(t *testing.T) {
	e := bulkEnv(t)
	links := previewLinks(t, e, "other_issuer")
	for name, tok := range map[string]string{"none": "", "wrong": "deadbeef", "other session": e.s.csrfTokenFor("another-session")} {
		form := url.Values{"filter": {"other_issuer"}, "link": links}
		if tok != "" {
			form.Set("csrf_token", tok)
		}
		req := httptest.NewRequest(http.MethodPost, "/users/sso-bulk-unlink", strings.NewReader(form.Encode()))
		req.RemoteAddr = "172.18.0.9:5555"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: e.tokens["admin"]})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("CSRF %s: HTTP %d, want 403", name, rec.Code)
		}
	}
	if !linkedIDs(t, e)["alice"] {
		t.Error("a POST without a valid CSRF token unlinked an account")
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'user_sso_unlink'`).Scan(&n)
	if n != 0 {
		t.Errorf("%d audit rows after refused requests", n)
	}
}

// The conditional UPDATE is the guard that closes the read-to-write window:
// it must refuse a key the account is not linked to, and an empty key.
func TestUnlinkUserSSOIfLinkedToKeyGuard(t *testing.T) {
	e := bulkEnv(t)
	before, _ := models.GetUserByID(e.db, e.ids["alice"])
	for _, key := range []string{"", "not-the-key", models.SSOLinkKey(bulkNewIssuer, "sub-alice")} {
		changed, err := models.UnlinkUserSSOIfLinkedTo(e.db, e.ids["alice"], key)
		if err != nil || changed {
			t.Errorf("key %q: changed=%v err=%v", key, changed, err)
		}
	}
	if after, _ := models.GetUserByID(e.db, e.ids["alice"]); after.SSOLinkKey != before.SSOLinkKey || after.SSOLinkSubject != "sub-alice" {
		t.Error("a wrong key changed the link")
	}
	if changed, err := models.UnlinkUserSSOIfLinkedTo(e.db, e.ids["alice"], before.SSOLinkKey); err != nil || !changed {
		t.Fatalf("right key: changed=%v err=%v", changed, err)
	}
}
