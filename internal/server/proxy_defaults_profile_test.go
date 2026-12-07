// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Tests for the default middleware profile (T-1162), in the style of
// proxy_defaults_test.go.

func newTestProfile(t *testing.T, s *Server, name, wafMode string) int64 {
	t.Helper()
	p := &models.MiddlewareProfile{Name: name, SecurityHeaders: true, CustomRespHeaders: `{"X-Profile":"` + name + `"}`}
	if wafMode != "" {
		p.WAFMode, p.WAFCRS, p.WAFParanoia = wafMode, true, 1
	}
	id, err := models.CreateMiddlewareProfile(s.DB, p)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The defaults page saves a default profile, refuses one that does not
// exist, keeps the other defaults, and logs it; a profile-only set of
// defaults is kept (not read as "no defaults").
func TestProxyDefaultProfileSavedAndValidated(t *testing.T) {
	e := newSecEnv(t)
	pid := newTestProfile(t, e.s, "Hardened", "")
	e.setDefaults(t, url.Values{"default_middleware_profile_id": {strconv.FormatInt(pid, 10)}})
	d := loadProxyDefaults(e.db)
	if d.ProfileID != pid || d.Empty() || d.Count() != 1 {
		t.Fatalf("profile-only defaults: %+v", d)
	}
	page := e.defaultsPage(t)
	if c := controlNamed(renderedFormControls(t, page, "proxy-host-form"), "default_middleware_profile_id"); c == nil {
		t.Fatal("no default profile picker on the defaults page")
	}
	if !strings.Contains(page, `value="`+strconv.FormatInt(pid, 10)+`" selected`) {
		t.Errorf("saved default profile not selected on the defaults page")
	}
	// A missing profile is refused and nothing changes.
	base := submission(renderedFormControls(t, page, "proxy-host-form"))
	rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts/defaults", withValues(base, url.Values{"default_middleware_profile_id": {"9999"}, "robots_txt_disallow_all": {"on"}}))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "no longer exists") {
		t.Fatalf("missing profile accepted: %d", rec.Code)
	}
	rec = e.do(t, "admin", http.MethodPost, "/proxy-hosts/defaults", withValues(base, url.Values{"default_middleware_profile_id": {"-3"}}))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "no longer exists") {
		t.Fatalf("negative profile accepted: %d", rec.Code)
	}
	if d := loadProxyDefaults(e.db); d.ProfileID != pid || len(d.Values) != 0 {
		t.Fatalf("a refused save changed the defaults: %+v", d)
	}
	// With another default; then None clears the profile only.
	e.setDefaults(t, url.Values{"robots_txt_disallow_all": {"on"}})
	if d := loadProxyDefaults(e.db); d.ProfileID != pid || len(d.Values) != 1 {
		t.Fatalf("saving the page again dropped the profile: %+v", d)
	}
	e.setDefaults(t, url.Values{"default_middleware_profile_id": {"0"}})
	if d := loadProxyDefaults(e.db); d.ProfileID != 0 || len(d.Values) != 1 {
		t.Fatalf("None did not clear the profile: %+v", d)
	}
	var detail string
	_ = e.db.QueryRow(`SELECT detail FROM activity_log WHERE action='proxy_defaults_update' AND detail LIKE '%Hardened%' LIMIT 1`).Scan(&detail)
	if !strings.Contains(detail, `middleware profile "Hardened"`) {
		t.Errorf("activity log does not name the default profile: %q", detail)
	}
}

// A default profile deleted later reads as none everywhere and fails
// nothing: the defaults page warns, the new form selects None, the API
// creates without it, apply changes nothing.
func TestProxyDefaultProfileStaleIsNone(t *testing.T) {
	e := newSecEnv(t)
	pid := newTestProfile(t, e.s, "Gone", "")
	e.setDefaults(t, url.Values{"default_middleware_profile_id": {strconv.FormatInt(pid, 10)}})
	if err := models.DeleteMiddlewareProfile(e.db, pid); err != nil {
		t.Fatal(err)
	}
	d := loadProxyDefaults(e.db)
	if d.ProfileID != 0 || d.Profile != nil || d.StaleProfileID != pid || !d.Empty() {
		t.Fatalf("stale profile not read as none: %+v", d)
	}
	if !strings.Contains(e.defaultsPage(t), "data-default-profile-stale") {
		t.Errorf("defaults page does not say the profile was deleted")
	}
	page := e.do(t, "admin", http.MethodGet, "/proxy-hosts/new", nil).Body.String()
	if strings.Contains(page, `selected>Gone`) {
		t.Errorf("deleted profile preselected")
	}
	rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "stale.api.test", "forward_host": "10.0.0.5", "forward_port": 80, "enabled": true})
	if rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), "middleware_profile_id") {
		t.Fatalf("API create with a stale default: %d %s", rec.Code, rec.Body.String())
	}
	// The page saves again (drops it) without an error.
	e.setDefaults(t, nil)
	if raw, _ := models.GetSetting(e.db, settingProxyHostDefaults); raw != "" {
		t.Errorf("saving after the profile was deleted kept %q", raw)
	}
}

// The new-host form, guided and advanced, for an admin and a non-admin,
// preselects the default profile; with none it selects None as before.
func TestNewProxyHostFormPreselectsDefaultProfile(t *testing.T) {
	e := newSecEnv(t)
	newTestProfile(t, e.s, "Other", "")
	pid := newTestProfile(t, e.s, "Hardened", "")
	sel := func(who, suffix string) string {
		rec := e.do(t, who, http.MethodGet, "/proxy-hosts/new"+suffix, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", who, rec.Code)
		}
		controls := renderedFormControls(t, rec.Body.String(), "proxy-host-form")
		if controlNamed(controls, "middleware_profile_id") == nil {
			t.Fatalf("%s%s: no profile picker", who, suffix)
		}
		return submission(controls).Get("middleware_profile_id")
	}
	if v := sel("admin", ""); v != "0" {
		t.Errorf("no default: selected %q", v)
	}
	e.setDefaults(t, url.Values{"default_middleware_profile_id": {strconv.FormatInt(pid, 10)}})
	for _, who := range []string{"admin", "alice"} {
		for _, suffix := range []string{"", "?mode=advanced"} {
			if v := sel(who, suffix); v != strconv.FormatInt(pid, 10) {
				t.Errorf("%s%s: selected %q, want %d", who, suffix, v, pid)
			}
		}
	}
	// Creating from the form attaches it (alice: a non-admin may attach any profile).
	form := withValues(submission(renderedFormControls(t, e.do(t, "alice", http.MethodGet, "/proxy-hosts/new?mode=advanced", nil).Body.String(), "proxy-host-form")),
		url.Values{"domains": {"alice-form.test"}, "forward_host": {"203.0.113.10"}, "forward_port": {"80"}})
	if rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("alice create: %d %s", rec.Code, rec.Body.String())
	}
	hosts, _ := models.ListProxyHosts(e.db, 1, 0, true, nil)
	var got int64
	for _, h := range hosts {
		if h.Domains == "alice-form.test" {
			got = models.ProxyHostProfileID(e.db, h.ID)
		}
	}
	if got != pid {
		t.Errorf("alice's new host has profile %d, want %d", got, pid)
	}
}

// API create: the default profile is attached when the request names none,
// listed in defaults_applied; an explicit middleware_profile_id (0 too)
// wins; apply_defaults:false opts out; a missing profile is refused; a
// non-admin gets it too.
func TestAPICreateAppliesDefaultProfile(t *testing.T) {
	e := newSecEnv(t)
	pid := newTestProfile(t, e.s, "Hardened", "")
	other := newTestProfile(t, e.s, "Other", "")
	e.setDefaults(t, url.Values{"default_middleware_profile_id": {strconv.FormatInt(pid, 10)}})
	n := 0
	create := func(who string, extra map[string]any) (int, map[string]any, int64) {
		t.Helper()
		n++
		body := map[string]any{"domains": "p" + strconv.Itoa(n) + ".api.test", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true}
		for k, v := range extra {
			body[k] = v
		}
		rec := e.apiJSON(t, who, http.MethodPost, "/api/v1/proxy-hosts", body)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		var prof int64
		if id, ok := out["id"].(float64); ok {
			prof = models.ProxyHostProfileID(e.db, int64(id))
		}
		return rec.Code, out, prof
	}
	applied := func(out map[string]any) bool {
		list, _ := out["defaults_applied"].([]any)
		for _, v := range list {
			if v == "middleware_profile_id" {
				return true
			}
		}
		return false
	}
	if code, out, prof := create("admin", nil); code != http.StatusCreated || prof != pid || !applied(out) {
		t.Errorf("default: %d prof=%d out=%v", code, prof, out)
	}
	if code, out, prof := create("alice", nil); code != http.StatusCreated || prof != pid || !applied(out) {
		t.Errorf("non-admin default: %d prof=%d out=%v", code, prof, out)
	}
	if code, out, prof := create("admin", map[string]any{"apply_defaults": false}); code != http.StatusCreated || prof != 0 || applied(out) {
		t.Errorf("apply_defaults false: %d prof=%d out=%v", code, prof, out)
	}
	if code, out, prof := create("admin", map[string]any{"middleware_profile_id": other}); code != http.StatusCreated || prof != other || applied(out) {
		t.Errorf("explicit: %d prof=%d out=%v", code, prof, out)
	}
	if code, out, prof := create("admin", map[string]any{"middleware_profile_id": 0}); code != http.StatusCreated || prof != 0 || applied(out) {
		t.Errorf("explicit none: %d prof=%d out=%v", code, prof, out)
	}
	if code, _, _ := create("admin", map[string]any{"middleware_profile_id": 4242}); code != http.StatusBadRequest {
		t.Errorf("missing explicit profile: %d", code)
	}
	if code, _, _ := create("admin", map[string]any{"middleware_profile_id": -1}); code != http.StatusBadRequest {
		t.Errorf("negative profile: %d", code)
	}
}

// Apply defaults with a default profile: the preview shows old -> new by
// name, Caddy is asked with the new profile built in, the confirm attaches
// it and the Activity Log names it; a host already on it is unchanged.
func TestBulkApplyDefaultProfilePreviewConfirm(t *testing.T) {
	// Caddy refuses host one without the profile's header: it is only
	// applied when the check builds it with the new profile.
	a := newApplyEnv(t, func(body string) bool { return !routeForHas(body, "one.example.test", "X-Profile") })
	pid := newTestProfile(t, a.s, "Hardened", "")
	old := newTestProfile(t, a.s, "Legacy", "")
	h1 := a.host(t, "one.example.test")
	h2 := a.host(t, "two.example.test")
	h3 := a.host(t, "three.example.test")
	_ = models.SetProxyHostProfile(a.db, h2, old)
	_ = models.SetProxyHostProfile(a.db, h3, pid)
	if err := saveProxyDefaultsWithProfile(a.db, nil, pid, "admin@t"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"ids[]": {strconv.FormatInt(h1, 10), strconv.FormatInt(h2, 10), strconv.FormatInt(h3, 10)}}
	preview := a.post(t, context.Background(), form)
	s1, s2, s3 := applyHostSection(t, preview, h1), applyHostSection(t, preview, h2), applyHostSection(t, preview, h3)
	if !strings.Contains(s1, `data-apply-change="MiddlewareProfile"`) || !strings.Contains(s1, "None") || !strings.Contains(s1, "Hardened") {
		t.Errorf("host 1 preview: %s", s1)
	}
	if !strings.Contains(s2, "Legacy") || !strings.Contains(s2, "Hardened") {
		t.Errorf("host 2 preview: %s", s2)
	}
	if !strings.Contains(s3, `data-apply-status="unchanged"`) {
		t.Errorf("host 3 already on the profile: %s", s3)
	}
	if !strings.Contains(preview, `name="field" value="MiddlewareProfile"`) {
		t.Errorf("profile not in the field picker")
	}
	page := a.post(t, context.Background(), submission(renderedFormControls(t, preview, "proxy-defaults-confirm")))
	for _, id := range []int64{h1, h2, h3} {
		if got := models.ProxyHostProfileID(a.db, id); got != pid {
			t.Errorf("host %d profile %d, want %d", id, got, pid)
		}
	}
	if !strings.Contains(applyHostSection(t, page, h2), `data-apply-status="applied"`) {
		t.Errorf("host 2 not applied")
	}
	var detail string
	_ = a.db.QueryRow(`SELECT detail FROM activity_log WHERE action='proxy_defaults_apply' AND target=?`, "proxy:"+strconv.FormatInt(h2, 10)).Scan(&detail)
	if !strings.Contains(detail, `middleware profile "Legacy" → "Hardened"`) {
		t.Errorf("activity log: %q", detail)
	}
	// Unticking the profile leaves it out.
	h4 := a.host(t, "four.example.test")
	p2 := a.post(t, context.Background(), url.Values{"ids[]": {strconv.FormatInt(h4, 10)}, "fields_chosen": {"1"}})
	if strings.Contains(applyHostSection(t, p2, h4), "MiddlewareProfile") {
		t.Errorf("unticked profile still planned")
	}
}

// A changed default profile — another profile, or the same one edited —
// changes the fingerprint, so a confirm of the old preview applies nothing.
func TestBulkApplyDefaultProfileFingerprint(t *testing.T) {
	a := newApplyEnv(t, nil)
	pid := newTestProfile(t, a.s, "A", "")
	other := newTestProfile(t, a.s, "B", "")
	h := a.host(t, "fp.example.test")
	_ = saveProxyDefaultsWithProfile(a.db, nil, pid, "admin@t")
	form := url.Values{"ids[]": {strconv.FormatInt(h, 10)}}
	preview := a.post(t, context.Background(), form)
	confirm := submission(renderedFormControls(t, preview, "proxy-defaults-confirm"))

	_ = saveProxyDefaultsWithProfile(a.db, nil, other, "admin@t")
	page := a.post(t, context.Background(), confirm)
	if !strings.Contains(page, "data-apply-stale") || models.ProxyHostProfileID(a.db, h) != 0 {
		t.Fatalf("confirm applied after the default profile changed")
	}
	// Back to A, but A edited since: still stale.
	_ = saveProxyDefaultsWithProfile(a.db, nil, pid, "admin@t")
	if _, err := a.db.Exec(`UPDATE middleware_profiles SET description='x', updated_at=datetime('now','+1 minute') WHERE id=?`, pid); err != nil {
		t.Fatal(err)
	}
	page = a.post(t, context.Background(), confirm)
	if !strings.Contains(page, "data-apply-stale") || models.ProxyHostProfileID(a.db, h) != 0 {
		t.Fatalf("confirm applied after the default profile was edited")
	}
	// And plain hash check.
	d := loadProxyDefaults(a.db)
	h1 := proxyDefaultsPlanHash(a.s.planProxyDefaults(httptestReq(), &models.User{ID: 1, Role: models.RoleAdmin}, a.serverID, []int64{h}, d, []string{proxyDefaultProfileField}))
	d.Profile.UpdatedAt = d.Profile.UpdatedAt.Add(1)
	h2 := proxyDefaultsPlanHash(a.s.planProxyDefaults(httptestReq(), &models.User{ID: 1, Role: models.RoleAdmin}, a.serverID, []int64{h}, d, []string{proxyDefaultProfileField}))
	if h1 == h2 {
		t.Errorf("fingerprint ignores the profile's last change")
	}
}

// A WAF default profile on a server whose Caddy has no Coraza: the host is
// skipped with the reason, another default still applies to other hosts
// whose change has no profile, and nothing breaks.
func TestBulkApplyDefaultProfileWAFPreflightSkips(t *testing.T) {
	a := newApplyEnv(t, nil)
	a.noWAF = true
	pid := newTestProfile(t, a.s, "Shield", models.WAFModeBlock)
	onProfile := a.host(t, "has.example.test")
	_ = models.SetProxyHostProfile(a.db, onProfile, pid)
	fresh := a.host(t, "fresh.example.test")
	if err := saveProxyDefaultsWithProfile(a.db, map[string]any{"RobotsTxtDisallowAll": true}, pid, "admin@t"); err != nil {
		t.Fatal(err)
	}
	page := a.previewThenConfirm(t, context.Background(), []int64{onProfile, fresh})
	if sf := applyHostSection(t, page, fresh); !strings.Contains(sf, `data-apply-status="skipped"`) || !strings.Contains(sf, "Coraza") {
		t.Errorf("fresh host not skipped for WAF: %s", sf)
	}
	if so := applyHostSection(t, page, onProfile); !strings.Contains(so, `data-apply-status="applied"`) {
		t.Errorf("host already on the profile should still get the other default: %s", so)
	}
	if models.ProxyHostProfileID(a.db, fresh) != 0 {
		t.Errorf("WAF profile attached on a server without Coraza")
	}
	if hh, _ := models.GetProxyHost(a.db, onProfile); !hh.RobotsTxtDisallowAll {
		t.Errorf("the batch did not go on")
	}
}

// A non-admin's host gets the default profile on apply, held to the same
// checks as the form (exists; the Caddy check runs with the owner kept).
func TestBulkApplyDefaultProfileNonAdminHost(t *testing.T) {
	e := newSecEnv(t)
	pid := newTestProfile(t, e.s, "Hardened", "")
	id, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "alice.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	e.setDefaults(t, url.Values{"default_middleware_profile_id": {strconv.FormatInt(pid, 10)}})
	preview := e.applyDefaults(t, url.Values{"ids[]": {strconv.FormatInt(id, 10)}})
	if s := applyHostSection(t, preview, id); !strings.Contains(s, `data-apply-status="ready"`) {
		t.Fatalf("alice's host: %s", s)
	}
	_ = e.confirmDefaults(t, preview)
	if got := models.ProxyHostProfileID(e.db, id); got != pid {
		t.Fatalf("alice's host profile %d", got)
	}
	// Non-admins cannot reach the apply page or the defaults page.
	if rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts/defaults", url.Values{"default_middleware_profile_id": {"1"}}); rec.Code == http.StatusSeeOther {
		t.Errorf("alice saved defaults")
	}
}

// The profile deleted between preview and confirm: nothing is attached.
func TestBulkApplyDefaultProfileDeletedBeforeConfirm(t *testing.T) {
	a := newApplyEnv(t, nil)
	pid := newTestProfile(t, a.s, "Brief", "")
	h := a.host(t, "brief.example.test")
	_ = saveProxyDefaultsWithProfile(a.db, nil, pid, "admin@t")
	preview := a.post(t, context.Background(), url.Values{"ids[]": {strconv.FormatInt(h, 10)}})
	if err := models.DeleteMiddlewareProfile(a.db, pid); err != nil {
		t.Fatal(err)
	}
	page := a.post(t, context.Background(), submission(renderedFormControls(t, preview, "proxy-defaults-confirm")))
	if models.ProxyHostProfileID(a.db, h) != 0 {
		t.Fatalf("deleted profile attached")
	}
	if !strings.Contains(page, "data-apply-no-defaults") && !strings.Contains(page, "data-apply-stale") {
		t.Errorf("no stale/none notice: %s", page[:200])
	}
}

// saveProxyDefaultsHost re-checks the profile at save time.
func TestSaveProxyDefaultsHostProfileGuards(t *testing.T) {
	a := newApplyEnv(t, nil)
	pid := newTestProfile(t, a.s, "Late", "")
	other := newTestProfile(t, a.s, "Other", "")
	h := a.host(t, "late.example.test")
	_ = saveProxyDefaultsWithProfile(a.db, nil, pid, "admin@t")
	plan := func() *proxyDefaultsHostPlan {
		d := loadProxyDefaults(a.db)
		return a.s.planProxyDefaults(httptestReq(), &models.User{ID: 1, Role: models.RoleAdmin}, a.serverID, []int64{h}, d, []string{proxyDefaultProfileField})[0]
	}
	p := plan()
	_ = models.SetProxyHostProfile(a.db, h, other) // edited since the plan
	a.s.saveProxyDefaultsHost(httptestReq(), p)
	if p.Applied || models.ProxyHostProfileID(a.db, h) != other {
		t.Errorf("host whose profile changed since the plan was overwritten")
	}
	_ = models.SetProxyHostProfile(a.db, h, 0)
	p = plan()
	_, _ = a.db.Exec(`DELETE FROM middleware_profiles WHERE id=?`, pid)
	a.s.saveProxyDefaultsHost(httptestReq(), p)
	if p.Applied || models.ProxyHostProfileID(a.db, h) != 0 {
		t.Errorf("deleted profile attached at save")
	}
}

// routeForHas reports whether a loaded config's route for domain mentions
// want (true when there is no route for domain at all).
func routeForHas(body, domain, want string) bool {
	var cfg map[string]any
	if json.Unmarshal([]byte(body), &cfg) != nil {
		return true
	}
	servers, _ := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	found := false
	for _, srv := range servers {
		routes, _ := srv.(map[string]any)["routes"].([]any)
		for _, rt := range routes {
			b, _ := json.Marshal(rt)
			if strings.Contains(string(b), `"`+domain+`"`) {
				found = true
				if strings.Contains(string(b), want) {
					return true
				}
			}
		}
	}
	return !found
}

func httptestReq() *http.Request {
	r, _ := http.NewRequest(http.MethodPost, "/", nil)
	return r
}
