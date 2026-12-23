// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Handlers for proxy host defaults (issue #209); see proxy_defaults.go.
// Every route here is in the admin-only group; each handler checks again so
// a routing mistake cannot open it to other roles.

// GET /proxy-hosts/defaults — the proxy host form in defaults mode.
func (s *Server) getProxyHostDefaults(w http.ResponseWriter, r *http.Request) {
	if !isAdminUser(s.currentUser(r)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	d := loadProxyDefaults(s.DB)
	host := newProxyHostFromDefaults(d, s.currentUser(r))
	s.renderProxyDefaultsForm(w, r, &host, d, d.ProfileID, "", r.URL.Query().Get("saved") == "1")
}

// renderProxyDefaultsForm shows the defaults page; profileID is the default
// middleware profile the picker shows selected (T-1162).
func (s *Server) renderProxyDefaultsForm(w http.ResponseWriter, r *http.Request, host *models.ProxyHost, d proxyDefaults, profileID int64, errMsg string, saved bool) {
	profiles, _ := models.ListMiddlewareProfiles(s.DB)
	s.render(w, r, "proxy_host_form.html", map[string]any{
		"Profiles":             profiles,
		"DefaultProfileID":     profileID,
		"DefaultsStaleProfile": d.StaleProfileID,
		"User":                 s.currentUser(r),
		"Host":                 host,
		"DefaultsMode":         true,
		"DefaultsRows":         d.Rows(),
		"DefaultsIgnored":      d.Ignored,
		"DefaultsBroken":       d.Unreadable,
		"DefaultsUpdatedBy":    d.UpdatedBy,
		"DefaultsUpdatedAt":    d.UpdatedAt,
		"DefaultsSaved":        saved,
		"Error":                errMsg,
		"Section":              "proxy",
	})
}

// POST /proxy-hosts/defaults — save the defaults. The form is parsed by the
// same parser as a proxy host; the fields that differ from a new host's
// built-in starting values become the defaults.
func (s *Server) postProxyHostDefaults(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if !isAdminUser(cu) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	// The identity fields are not on the defaults form, and whatever a
	// crafted request sends for them is ignored (proxyDefaultsExcluded); the
	// parser needs a port all the same.
	r.Form.Set("forward_port", "0")
	stored := loadProxyDefaults(s.DB)
	// T-1162: the default middleware profile. 0 or empty is none; any other
	// value must name a profile that exists now.
	var profileID int64
	if raw := strings.TrimSpace(r.FormValue("default_middleware_profile_id")); raw != "" {
		id, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || id < 0 {
			profileID = -1
		} else {
			profileID = id
		}
	}
	p, err := parseProxyHostForm(r)
	if err != nil {
		// Keep what was typed: parse again without the field that failed
		// (client certificate authentication is the only one that can).
		msg := err.Error()
		r.Form.Set("client_auth_mode", "")
		if again, err2 := parseProxyHostForm(r); err2 == nil {
			s.renderProxyDefaultsForm(w, r, again, stored, profileID, msg, false)
			return
		}
		host := newProxyHostFromDefaults(stored, cu)
		s.renderProxyDefaultsForm(w, r, &host, stored, profileID, msg, false)
		return
	}
	if msg := s.proxyDefaultsValueProblem(r, p); msg != "" {
		s.renderProxyDefaultsForm(w, r, p, stored, profileID, msg, false)
		return
	}
	var profileName string
	if profileID != 0 {
		prof, perr := models.GetMiddlewareProfile(s.DB, profileID)
		if perr != nil {
			http.Error(w, "read middleware profile: "+perr.Error(), http.StatusInternalServerError)
			return
		}
		if prof == nil {
			s.renderProxyDefaultsForm(w, r, p, stored, 0, s.tr(r, "proxy_defaults.error.profile_missing"), false)
			return
		}
		profileName = prof.Name
	}
	values := proxyDefaultsFromHost(p)
	if err := saveProxyDefaultsWithProfile(s.DB, values, profileID, cu.Email); err != nil {
		http.Error(w, "save proxy host defaults: "+err.Error(), http.StatusInternalServerError)
		return
	}
	names := make([]string, 0, len(values))
	for _, f := range proxyDefaultFields() {
		if _, ok := values[f.Name]; ok {
			names = append(names, f.Name)
		}
	}
	if profileID != 0 {
		names = append([]string{fmt.Sprintf("middleware profile %q", profileName)}, names...)
	}
	_ = models.LogActivity(s.DB, s.currentServerID(r), cu.Email, "proxy_defaults_update", "proxy-host-defaults",
		fmt.Sprintf("%d default(s)%s", len(names), fieldListSuffix(names)), true)
	http.Redirect(w, r, "/proxy-hosts/defaults?saved=1", http.StatusSeeOther)
}

// POST /proxy-hosts/defaults/reset — forget every default.
func (s *Server) postProxyHostDefaultsReset(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if !isAdminUser(cu) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := models.DeleteSetting(s.DB, settingProxyHostDefaults); err != nil {
		http.Error(w, "reset proxy host defaults: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = models.LogActivity(s.DB, s.currentServerID(r), cu.Email, "proxy_defaults_reset", "proxy-host-defaults", "", true)
	http.Redirect(w, r, "/proxy-hosts/defaults?saved=1", http.StatusSeeOther)
}

// proxyDefaultsValueProblem checks the defaults' own values the way a host
// save checks them, so a default can never be a value no host may have.
func (s *Server) proxyDefaultsValueProblem(r *http.Request, p *models.ProxyHost) string {
	if msg := validateSSLFlags(p.SSLEnabled, p.SSLForced, 0); msg != "" {
		return msg
	}
	if msg := validateForwardAuthURL(p.ForwardAuthURL); msg != "" {
		return msg
	}
	if label := proxyDefaultsURLWithUserinfo(p); label != "" {
		return s.tr(r, "proxy_defaults.error.userinfo", "field", label)
	}
	return s.routeFieldError(r, p)
}

// proxyDefaultsURLWithUserinfo returns the label of a URL field of p that
// carries a user name or password (user:pass@host), or "". Every new host,
// a non-admin account's too, starts with the defaults and shows them on its
// form, so a default must not hold credentials.
func proxyDefaultsURLWithUserinfo(p *models.ProxyHost) string {
	for _, f := range proxyDefaultFields() {
		if f.kind != reflect.String || !strings.HasSuffix(f.Name, "URL") {
			continue
		}
		if urlHasUserinfo(f.get(p).(string)) {
			return proxyFieldLabel(f.Name)
		}
	}
	return ""
}

// urlHasUserinfo reports whether raw, with or without a scheme, names a
// user (user@ or user:pass@) before its host.
func urlHasUserinfo(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		// Not a URL Go can read: refuse an '@' before the first '/', '?' or
		// '#' after the scheme, as a URL parser would read it as userinfo.
		rest := raw[strings.Index(raw, "://")+3:]
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest = rest[:i]
		}
		return strings.Contains(rest, "@")
	}
	return u.User != nil
}

// fieldListSuffix is ": A, B, C" (at most ten names, then "and N more").
func fieldListSuffix(names []string) string {
	if len(names) == 0 {
		return ""
	}
	shown := names
	more := 0
	if len(shown) > 10 {
		more = len(shown) - 10
		shown = shown[:10]
	}
	out := ": " + strings.Join(shown, ", ")
	if more > 0 {
		out += fmt.Sprintf(" and %d more", more)
	}
	return out
}

// --- apply to existing hosts ----------------------------------------------

// proxyDefaultsChange is one field a host would change.
type proxyDefaultsChange struct {
	Field string
	Label string
	From  string
	To    string
	// from and to are the field values (string, bool or int64); for the
	// middleware profile (proxyDefaultProfileField) the profile IDs.
	from, to any
	// stamp is the new profile's last change (T-1162), so the confirmation
	// fingerprint changes when the default profile is edited.
	stamp string
}

// proxyDefaultsHostPlan is what applying the defaults does to one host.
type proxyDefaultsHostPlan struct {
	ID      int64
	Domains string
	Owner   string
	Changes []proxyDefaultsChange
	// Skip says why the host is left as it is; "" with changes means the
	// host is ready, "" without changes means it already matches.
	Skip    string
	Applied bool
	// base is the host as it was read for the plan, updated the same host
	// with the changes, as the checks and Caddy saw it.
	base, updated *models.ProxyHost
	// baseProfile is the host's middleware profile when it was read;
	// newProfile the one it gets, when the profile is among the changes
	// (profileChange), as Caddy is asked about it.
	baseProfile, newProfile int64
	profileChange           bool
	// approvedCA (v2.78.2) is the client certificate CA file list of the
	// defaults the plan was built from: the host's list is approved when
	// it is this one (approveDefaultClientAuthCA).
	approvedCA string
}

// Ready reports whether the host has changes and passed every check.
func (p *proxyDefaultsHostPlan) Ready() bool { return p.Skip == "" && len(p.Changes) > 0 }

// proxyDefaultsFieldChoice is one default on the apply page.
type proxyDefaultsFieldChoice struct {
	proxyDefaultRow
	Selected bool
}

// POST /proxy-hosts/bulk-apply-defaults — without confirm=1, show which
// fields would change on each selected host and which hosts would be
// skipped; with confirm=1, apply and show the result.
func (s *Server) bulkApplyProxyDefaults(w http.ResponseWriter, r *http.Request) {
	cu := s.currentUser(r)
	if !isAdminUser(cu) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	ids := parseBulkIDs(r.Form["ids[]"])
	if len(ids) == 0 {
		http.Redirect(w, r, "/proxy-hosts", http.StatusSeeOther)
		return
	}
	d := loadProxyDefaults(s.DB)
	fields := selectedProxyDefaultFields(r, d)
	serverID := s.currentServerID(r)
	plans := s.planProxyDefaults(r, cu, serverID, ids, d, fields)
	planHash := proxyDefaultsPlanHash(plans)
	confirmed := r.FormValue("confirm") == "1"
	// The confirmation applies exactly the preview it was given: when the
	// defaults or a selected host changed since, the preview is shown again.
	stale := false
	if confirmed && r.FormValue("plan") != planHash {
		confirmed, stale = false, true
	}
	if confirmed {
		s.applyProxyDefaultsPlan(r, cu, serverID, plans)
	}
	selected := map[string]bool{}
	for _, f := range fields {
		selected[f] = true
	}
	var choices []proxyDefaultsFieldChoice
	for _, row := range d.Rows() {
		choices = append(choices, proxyDefaultsFieldChoice{proxyDefaultRow: row, Selected: selected[row.Field]})
	}
	var ready, unchanged, skipped, applied int
	for _, p := range plans {
		switch {
		case p.Applied:
			applied++
		case p.Skip != "":
			skipped++
		case len(p.Changes) == 0:
			unchanged++
		default:
			ready++
		}
	}
	idStrings := make([]string, len(ids))
	for i, id := range ids {
		idStrings[i] = strconv.FormatInt(id, 10)
	}
	s.render(w, r, "proxy_host_defaults_apply.html", map[string]any{
		"User":       cu,
		"Section":    "proxy",
		"Plans":      plans,
		"Fields":     choices,
		"IDs":        idStrings,
		"Confirmed":  confirmed,
		"Stale":      stale,
		"PlanHash":   planHash,
		"NoDefaults": d.Empty(),
		"Ready":      ready,
		"Unchanged":  unchanged,
		"Skipped":    skipped,
		"Applied":    applied,
	})
}

// parseBulkIDs reads ids[] values, dropping duplicates and junk.
func parseBulkIDs(raw []string) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, v := range raw {
		id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// selectedProxyDefaultFields is the defaults the apply page should copy:
// every default, unless the page's field picker was submitted
// (fields_chosen=1), then exactly the ticked ones that are still defaults.
func selectedProxyDefaultFields(r *http.Request, d proxyDefaults) []string {
	all := d.Names()
	if d.ProfileID != 0 {
		all = append([]string{proxyDefaultProfileField}, all...)
	}
	if r.FormValue("fields_chosen") != "1" {
		return all
	}
	ticked := map[string]bool{}
	for _, f := range r.Form["field"] {
		ticked[f] = true
	}
	var out []string
	for _, name := range all {
		if ticked[name] {
			out = append(out, name)
		}
	}
	return out
}

// planProxyDefaults works out, for each selected host on serverID, which of
// fields would change and whether the result passes the checks a save of
// that host by its owner would make.
func (s *Server) planProxyDefaults(r *http.Request, admin *models.User, serverID int64, ids []int64, d proxyDefaults, fields []string) []*proxyDefaultsHostPlan {
	owners := map[int64]string{}
	var plans []*proxyDefaultsHostPlan
	for _, id := range ids {
		plan := &proxyDefaultsHostPlan{ID: id}
		plans = append(plans, plan)
		ph, err := models.GetProxyHost(s.DB, id)
		if err != nil || ph == nil {
			plan.Skip = s.tr(r, "proxy_defaults.skip.not_found")
			continue
		}
		plan.Domains = ph.Domains
		plan.Owner = s.proxyOwnerLabel(r, ph.OwnerID, owners)
		if ph.ServerID != serverID {
			plan.Skip = s.tr(r, "proxy_defaults.skip.other_server")
			continue
		}
		updated := *ph
		plan.baseProfile = models.ProxyHostProfileID(s.DB, id)
		for _, name := range fields {
			if name == proxyDefaultProfileField {
				s.planProxyDefaultProfile(r, plan, d)
				continue
			}
			f, ok := proxyDefaultFieldByName(name)
			want, set := d.Values[name]
			if !ok || !set {
				continue
			}
			have := f.get(ph)
			if proxyDefaultValuesEqual(have, want) {
				continue
			}
			plan.Changes = append(plan.Changes, proxyDefaultsChange{Field: name, Label: proxyFieldLabel(name),
				From: proxyDefaultDisplay(have), To: proxyDefaultDisplay(want), from: have, to: want})
			f.set(&updated, want)
		}
		// v2.78.2: client certificate CA files the defaults set are an
		// administrator's choice, approved for any owner's host.
		plan.approvedCA = d.clientAuthCAFiles()
		approveDefaultClientAuthCA(&updated, plan.approvedCA)
		plan.base, plan.updated = ph, &updated
		if len(plan.Changes) == 0 {
			continue
		}
		if msg := s.proxyDefaultsHostProblem(r, admin, &updated); msg != "" {
			plan.Skip = msg
			continue
		}
		// T-1162: the host form's check for a profile with the WAF on: the
		// server's Caddy must have the Coraza module. Only this host is
		// skipped; the batch goes on.
		if plan.profileChange && s.profileWAFOn(plan.newProfile) {
			if msg := s.wafPreflight([]int64{serverID}); msg != "" {
				plan.Skip = msg
			}
		}
	}
	return plans
}

// planProxyDefaultProfile adds the default middleware profile to plan when
// the host has another one (or none). A stale default (profile deleted
// since) was read as none by loadProxyDefaults, so it changes nothing.
func (s *Server) planProxyDefaultProfile(r *http.Request, plan *proxyDefaultsHostPlan, d proxyDefaults) {
	if d.Profile == nil || d.ProfileID == plan.baseProfile {
		return
	}
	from := s.tr(r, "proxy_defaults.profile_none")
	if plan.baseProfile != 0 {
		from = fmt.Sprintf("#%d", plan.baseProfile)
		if prof, _ := models.GetMiddlewareProfile(s.DB, plan.baseProfile); prof != nil {
			from = prof.Name
		}
	}
	plan.Changes = append(plan.Changes, proxyDefaultsChange{Field: proxyDefaultProfileField, Label: proxyFieldLabel(proxyDefaultProfileField),
		From: from, To: d.Profile.Name, from: plan.baseProfile, to: d.ProfileID,
		stamp: d.Profile.UpdatedAt.UTC().Format("2006-01-02T15:04:05.000000000Z")})
	plan.newProfile, plan.profileChange = d.ProfileID, true
}

// proxyOwnerLabel is the owner column of the apply page.
func (s *Server) proxyOwnerLabel(r *http.Request, owner sql.NullInt64, cache map[int64]string) string {
	if !owner.Valid {
		return s.tr(r, "proxy_defaults.owner_global")
	}
	if l, ok := cache[owner.Int64]; ok {
		return l
	}
	l := fmt.Sprintf("#%d", owner.Int64)
	if u, err := models.GetUserByID(s.DB, owner.Int64); err == nil && u != nil {
		l = u.Email
	}
	cache[owner.Int64] = l
	return l
}

// proxyDefaultsHostProblem runs the checks a save of h makes, as h's owner:
// a host owned by a non-admin account is held to the account rules (the
// upstream and route checks, the buffer and rate limit limits), so an
// administrator cannot use defaults to give a tenant's host a setting the
// tenant could not save. The Caddy check comes later, for the whole batch.
func (s *Server) proxyDefaultsHostProblem(r *http.Request, admin *models.User, h *models.ProxyHost) string {
	if msg := validateSSLFlags(h.SSLEnabled, h.SSLForced, h.CertificateID); msg != "" {
		return msg
	}
	if msg := validateForwardAuthURL(h.ForwardAuthURL); msg != "" {
		return msg
	}
	if err := validateClientAuthInput(h.ClientAuthMode, h.ClientAuthCAFiles); err != nil {
		return err.Error()
	}
	if msg := s.pathMatcherError(r, h); msg != "" { // and routeFieldError
		return msg
	}
	return s.validateProxyUpstreamsForUser(s.proxyDefaultsCheckUser(admin, h.OwnerID), h)
}

// proxyDefaultsCheckUser is the account a host's checks run as: its owner
// when that is a non-admin account (or an owner that no longer exists, read
// as one, like isTenantOwner), otherwise the administrator applying.
func (s *Server) proxyDefaultsCheckUser(admin *models.User, owner sql.NullInt64) *models.User {
	if !s.isTenantOwner(owner) {
		return admin
	}
	if u, err := models.GetUserByID(s.DB, owner.Int64); err == nil && u != nil && !isAdminUser(u) {
		return u
	}
	return &models.User{ID: owner.Int64, Role: models.RoleUser}
}

// proxyDefaultsPlanHash identifies a preview: for every selected host with
// changes, whether it is skipped and each field's current and new value.
// The confirm form carries it, so the confirmation applies what the
// administrator saw and not defaults or hosts that changed in between.
func proxyDefaultsPlanHash(plans []*proxyDefaultsHostPlan) string {
	h := sha256.New()
	for _, p := range plans {
		if len(p.Changes) == 0 {
			continue
		}
		fmt.Fprintf(h, "host %d skip=%t\n", p.ID, p.Skip != "")
		for _, c := range p.Changes {
			from, _ := json.Marshal(c.from)
			to, _ := json.Marshal(c.to)
			fmt.Fprintf(h, "%s %s %s %s\n", c.Field, from, to, c.stamp)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// proxyDefaultsApplyMaxLoads caps the configurations one "apply defaults"
// loads into Caddy to check the hosts. Each check is a live /load of the
// whole server under the sync lock (T-0965), so finding the hosts Caddy
// refuses must not cost one load per host.
const proxyDefaultsApplyMaxLoads = 24

// applyProxyDefaultsPlan saves the ready hosts of plans that Caddy accepts
// (checkProxyDefaultsWithCaddy). A host is re-read just before it is saved
// and only the planned fields change on it; a host edited since it was
// checked is skipped, as the checks did not see the edit.
func (s *Server) applyProxyDefaultsPlan(r *http.Request, admin *models.User, serverID int64, plans []*proxyDefaultsHostPlan) {
	var ready []*proxyDefaultsHostPlan
	for _, p := range plans {
		if p.Ready() {
			ready = append(ready, p)
		}
	}
	if len(ready) > 0 {
		if r.Context().Err() != nil {
			for _, p := range ready {
				p.Skip = s.tr(r, "proxy_defaults.skip.cancelled")
			}
		} else {
			// The checks' /loads are live (T-0965): whatever happens
			// below, Caddy ends up synced from the database.
			resync := s.resyncAfterPreview(serverID)
			defer resync.unlessSynced()
			if s.checkProxyDefaultsWithCaddy(r, serverID, ready) {
				// A deferred sync would retry the same conflicted save.
				resync.synced()
			}
			defer func() {
				if changed := appliedProxyDefaultHosts(plans); len(changed) > 0 {
					resync.synced()
					s.syncChangedProxyHosts(admin.Email, changed)
				}
			}()
		}
	}
	applied, skipped := 0, 0
	for _, p := range plans {
		if p.Ready() {
			s.saveProxyDefaultsHost(r, p)
		}
		if len(p.Changes) == 0 {
			continue
		}
		if p.Applied {
			applied++
			names := make([]string, len(p.Changes))
			for i, c := range p.Changes {
				names[i] = c.Field
				if c.Field == proxyDefaultProfileField {
					names[i] = fmt.Sprintf("middleware profile %q → %q", c.From, c.To)
				}
			}
			_ = models.LogActivity(s.DB, serverID, admin.Email, "proxy_defaults_apply", fmt.Sprintf("proxy:%d", p.ID),
				p.Domains+fieldListSuffix(names), true)
			continue
		}
		skipped++
		_ = models.LogActivity(s.DB, serverID, admin.Email, "proxy_defaults_apply", fmt.Sprintf("proxy:%d", p.ID),
			fmt.Sprintf("%s: skipped: %s", p.Domains, p.Skip), false)
	}
	_ = models.LogActivity(s.DB, serverID, admin.Email, "proxy_bulk_defaults", "proxy-hosts",
		fmt.Sprintf("defaults applied to %d proxy host(s), %d skipped", applied, skipped), applied > 0 || skipped == 0)
}

// saveProxyDefaultsHost saves one checked host: re-read, unchanged since
// the plan, then only the planned fields set on the stored row.
func (s *Server) saveProxyDefaultsHost(r *http.Request, p *proxyDefaultsHostPlan) {
	cur, err := models.GetProxyHost(s.DB, p.ID)
	if err != nil || cur == nil {
		p.Skip = s.tr(r, "proxy_defaults.skip.not_found")
		return
	}
	if !reflect.DeepEqual(*cur, *p.base) || models.ProxyHostProfileID(s.DB, p.ID) != p.baseProfile {
		p.Skip = s.tr(r, "proxy_defaults.skip.edited")
		return
	}
	if p.profileChange {
		// The profile Caddy accepted must still be there (T-1162).
		if prof, _ := models.GetMiddlewareProfile(s.DB, p.newProfile); prof == nil {
			p.Skip = s.tr(r, "proxy_defaults.skip.profile_missing")
			return
		}
	}
	for _, c := range p.Changes {
		if f, ok := proxyDefaultFieldByName(c.Field); ok {
			f.set(cur, c.to)
		}
	}
	storedApproved := cur.ClientAuthCAFilesApproved
	approveDefaultClientAuthCA(cur, p.approvedCA) // v2.78.2
	if err := models.UpdateProxyHost(s.DB, cur); err != nil {
		if errors.Is(err, models.ErrProxyHostChanged) { // T-1168: edited between the re-read and the save
			p.Skip = s.tr(r, "proxy_defaults.skip.edited")
			return
		}
		log.Printf("apply proxy defaults: update %d: %v", p.ID, err)
		p.Skip = "could not save: " + err.Error()
		return
	}
	// v2.78.2: the fields are saved; an approval that cannot be written
	// leaves the host held (fail closed), which the Activity Log says.
	if err := s.recordClientAuthCAApproval(cur.ID, cur, storedApproved); err != nil {
		log.Printf("apply proxy defaults: client certificate CA approval of %d: %v", p.ID, err)
		_ = models.LogActivity(s.DB, cur.ServerID, "system", "proxy_defaults_apply", fmt.Sprintf("proxy:%d", p.ID),
			p.Domains+": the client certificate CA files from the defaults could not be recorded as approved; approve them on the host's edit page", false)
	}
	if p.profileChange {
		if err := models.SetProxyHostProfile(s.DB, p.ID, p.newProfile); err != nil {
			log.Printf("apply proxy defaults: middleware profile of %d: %v", p.ID, err)
			p.Skip = "could not save: " + err.Error()
			return
		}
	}
	p.Applied, p.updated = true, cur
}

// appliedProxyDefaultHosts are the hosts an apply saved.
func appliedProxyDefaultHosts(plans []*proxyDefaultsHostPlan) []*models.ProxyHost {
	var out []*models.ProxyHost
	for _, p := range plans {
		if p.Applied {
			out = append(out, p.updated)
		}
	}
	return out
}

// checkProxyDefaultsWithCaddy asks Caddy about the ready hosts, changed all
// at once, and skips the ones it refuses. When Caddy accepts them all that
// is one load. When it refuses, a binary search over the hosts not yet
// cleared finds one host it refuses (log2(n) loads), that host is skipped,
// and the rest are tried together again (one load), until Caddy accepts
// them: about log2(n)+1 loads for each refused host. A host is only applied
// when Caddy accepted it together with every other host being applied.
//
// It never makes more than proxyDefaultsApplyMaxLoads loads, and checks the
// request between loads: past the cap, or once the request is cancelled,
// the hosts not yet cleared are skipped, with Caddy's message and a hint to
// apply the defaults to fewer hosts at a time.
// It reports whether a config conflict also forbids the final resync.
func (s *Server) checkProxyDefaultsWithCaddy(r *http.Request, serverID int64, ready []*proxyDefaultsHostPlan) (conflict bool) {
	ctx := r.Context()
	loads := 0
	validate := func(group []*proxyDefaultsHostPlan) string {
		loads++
		rows := make([]models.ProxyHost, len(group))
		profiles := map[int64]int64{}
		for i, p := range group {
			rows[i] = *p.updated
			if p.profileChange {
				profiles[p.ID] = p.newProfile
			}
		}
		msg := s.previewProxyHostsValidate(serverID, rows, profiles)
		// The preview API returns display strings. Only a rejected host
		// warrants bisection. A version conflict stops the entire batch.
		switch msg {
		case caddy.ErrConfigChanged.Error(), caddy.ErrMissingConfigETag.Error(), errConfigRead.Error():
			for _, p := range ready {
				p.Skip = s.previewMessageFor(r, msg)
			}
			conflict = true
		}
		return msg
	}
	// stop is why no more loads may be made, or "".
	stop := func(refused string) string {
		if ctx.Err() != nil {
			return s.tr(r, "proxy_defaults.skip.cancelled")
		}
		if loads >= proxyDefaultsApplyMaxLoads {
			return s.tr(r, "proxy_defaults.skip.too_many", "error", s.previewMessageFor(r, refused), "count", proxyDefaultsApplyMaxLoads)
		}
		return ""
	}
	remaining := ready
	refused := validate(remaining)
	for refused != "" {
		if conflict {
			return true
		}
		// Find one host Caddy refuses in group, which it refused with msg.
		group, msg := remaining, refused
		for len(group) > 1 {
			if why := stop(msg); why != "" {
				for _, p := range remaining {
					p.Skip = why
				}
				return
			}
			first := group[:len(group)/2]
			if m := validate(first); m != "" {
				if conflict {
					return true
				}
				group, msg = first, m
			} else {
				group = group[len(group)/2:] // refused, but not its first half
			}
		}
		bad := group[0]
		bad.Skip = s.previewMessageFor(r, msg)
		next := remaining[:0:0]
		for _, p := range remaining {
			if p != bad {
				next = append(next, p)
			}
		}
		remaining = next
		if len(remaining) == 0 {
			return
		}
		if why := stop(refused); why != "" {
			for _, p := range remaining {
				p.Skip = why
			}
			return
		}
		refused = validate(remaining)
	}
	return false
}

// previewProxyHostsValidate is previewProxyHostValidate for several stored
// hosts changed at once. profiles (host ID -> profile ID) are middleware
// profiles the hosts would have instead of their stored ones (T-1162).
func (s *Server) previewProxyHostsValidate(serverID int64, rows []models.ProxyHost, profiles map[int64]int64) string {
	proxies, redirs, raws, certs, ok := s.serverResources(serverID)
	if !ok {
		return ""
	}
	byID := make(map[int64]models.ProxyHost, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
	}
	for i := range proxies {
		row, ok := byID[proxies[i].ID]
		if !ok {
			continue
		}
		row.OwnerID = previewOwner(row.OwnerID, proxies[i].OwnerID)
		if row.CreatedAt.IsZero() {
			row.CreatedAt = proxies[i].CreatedAt
		}
		proxies[i] = row
	}
	return friendlyCaddyRejection(s.validateProposedConfigProfiles(serverID, proxies, redirs, raws, certs, profiles), certs)
}

// --- REST API ----------------------------------------------------------------

// applyProxyDefaultsForAPI fills the fields a REST create request did not
// send with the proxy host defaults (within the account limits for a
// non-admin, as the form pre-fills them). A field the request sends, even
// as false, 0 or "", keeps the request's value. The checks that follow in
// the handler apply to the result.
//
// It returns the fields it filled by their API names (apiProxyFieldKey).
func (s *Server) applyProxyDefaultsForAPI(ph *models.ProxyHost, cu *models.User, body []byte) []string {
	d := loadProxyDefaults(s.DB)
	if d.Empty() {
		return nil
	}
	var present map[string]json.RawMessage
	_ = json.NewDecoder(bytes.NewReader(body)).Decode(&present)
	given := apiGivenProxyFields(present)
	start := newProxyHostFromDefaults(d, cu)
	var filled []string
	for _, name := range d.Names() {
		if given[name] {
			continue
		}
		if f, ok := proxyDefaultFieldByName(name); ok {
			f.set(ph, f.get(&start))
			filled = append(filled, apiProxyFieldKey(name))
		}
	}
	return filled
}

// apiProxyFieldKey is the API's JSON key for the ProxyHost field name (as in
// apiProxyHostInput, e.g. "security_headers_enabled"), or name itself for a
// field the API does not accept (its name in the JSON export).
func apiProxyFieldKey(name string) string {
	if f, ok := reflect.TypeOf(apiProxyHostInput{}).FieldByName(name); ok {
		if key, _, _ := strings.Cut(f.Tag.Get("json"), ","); key != "" && key != "-" {
			return key
		}
	}
	return name
}

// apiDefaultsHint is appended to any validation error of a create request
// once the proxy host defaults filled fields of the host; filled are their
// API names.
func apiDefaultsHint(msg string, filled []string) string {
	if msg == "" || len(filled) == 0 {
		return msg
	}
	return msg + " (the proxy host defaults set " + strings.Join(filled, ", ") + `; send "apply_defaults": false to create the host from the request alone)`
}

// apiGivenProxyFields returns the ProxyHost fields (by name) that the keys of
// a REST request body set. Keys match like encoding/json matches them: with
// Unicode case folding (strings.EqualFold), so "ſsl_forced" sets SSLForced.
func apiGivenProxyFields(present map[string]json.RawMessage) map[string]bool {
	out := map[string]bool{}
	typ := reflect.TypeOf(apiProxyHostInput{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if key == "" || key == "-" {
			key = f.Name
		}
		for k := range present {
			if strings.EqualFold(k, key) {
				out[f.Name] = true
				break
			}
		}
	}
	return out
}
