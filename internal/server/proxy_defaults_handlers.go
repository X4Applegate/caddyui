// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"strconv"
	"strings"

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
	s.renderProxyDefaultsForm(w, r, &host, d, "", r.URL.Query().Get("saved") == "1")
}

func (s *Server) renderProxyDefaultsForm(w http.ResponseWriter, r *http.Request, host *models.ProxyHost, d proxyDefaults, errMsg string, saved bool) {
	s.render(w, r, "proxy_host_form.html", map[string]any{
		"User":              s.currentUser(r),
		"Host":              host,
		"DefaultsMode":      true,
		"DefaultsRows":      d.Rows(),
		"DefaultsIgnored":   d.Ignored,
		"DefaultsBroken":    d.Unreadable,
		"DefaultsUpdatedBy": d.UpdatedBy,
		"DefaultsUpdatedAt": d.UpdatedAt,
		"DefaultsSaved":     saved,
		"Error":             errMsg,
		"Section":           "proxy",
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
	p, err := parseProxyHostForm(r)
	if err != nil {
		// Keep what was typed: parse again without the field that failed
		// (client certificate authentication is the only one that can).
		msg := err.Error()
		r.Form.Set("client_auth_mode", "")
		if again, err2 := parseProxyHostForm(r); err2 == nil {
			s.renderProxyDefaultsForm(w, r, again, stored, msg, false)
			return
		}
		host := newProxyHostFromDefaults(stored, cu)
		s.renderProxyDefaultsForm(w, r, &host, stored, msg, false)
		return
	}
	if msg := s.proxyDefaultsValueProblem(r, p); msg != "" {
		s.renderProxyDefaultsForm(w, r, p, stored, msg, false)
		return
	}
	values := proxyDefaultsFromHost(p)
	if err := saveProxyDefaults(s.DB, values, cu.Email); err != nil {
		http.Error(w, "save proxy host defaults: "+err.Error(), http.StatusInternalServerError)
		return
	}
	names := make([]string, 0, len(values))
	for _, f := range proxyDefaultFields() {
		if _, ok := values[f.Name]; ok {
			names = append(names, f.Name)
		}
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
	return s.routeFieldError(r, p)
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
	updated *models.ProxyHost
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
	confirmed := r.FormValue("confirm") == "1"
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
		for _, name := range fields {
			f, ok := proxyDefaultFieldByName(name)
			want, set := d.Values[name]
			if !ok || !set {
				continue
			}
			have := f.get(ph)
			if proxyDefaultValuesEqual(have, want) {
				continue
			}
			plan.Changes = append(plan.Changes, proxyDefaultsChange{Field: name, Label: proxyFieldLabel(name), From: proxyDefaultDisplay(have), To: proxyDefaultDisplay(want)})
			f.set(&updated, want)
		}
		plan.updated = &updated
		if len(plan.Changes) == 0 {
			continue
		}
		if msg := s.proxyDefaultsHostProblem(r, admin, &updated); msg != "" {
			plan.Skip = msg
		}
	}
	return plans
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

// applyProxyDefaultsPlan saves the ready hosts of plans. Caddy is asked
// first, with every ready host changed at once; when it refuses, each host
// is tried on its own to find the ones it refuses, and those are skipped.
func (s *Server) applyProxyDefaultsPlan(r *http.Request, admin *models.User, serverID int64, plans []*proxyDefaultsHostPlan) {
	readyHosts := func() []models.ProxyHost {
		var out []models.ProxyHost
		for _, p := range plans {
			if p.Ready() {
				out = append(out, *p.updated)
			}
		}
		return out
	}
	batch := readyHosts()
	if len(batch) == 0 {
		return
	}
	// The preview's /load is live (T-0965): whatever happens below, Caddy
	// ends up synced from the database.
	resync := s.resyncAfterPreview(serverID)
	defer resync.unlessSynced()
	if msg := s.previewProxyHostsValidate(serverID, batch); msg != "" {
		for _, p := range plans {
			if !p.Ready() {
				continue
			}
			if m := s.previewProxyHostValidate(serverID, p.updated); m != "" {
				p.Skip = s.previewMessageFor(r, m)
			}
		}
		if batch = readyHosts(); len(batch) > 0 {
			if msg := s.previewProxyHostsValidate(serverID, batch); msg != "" {
				for _, p := range plans {
					if p.Ready() {
						p.Skip = s.previewMessageFor(r, msg)
					}
				}
			}
		}
	}
	var changed []*models.ProxyHost
	skipped := 0
	for _, p := range plans {
		if p.Skip != "" && len(p.Changes) > 0 {
			skipped++
			_ = models.LogActivity(s.DB, serverID, admin.Email, "proxy_defaults_apply", fmt.Sprintf("proxy:%d", p.ID),
				fmt.Sprintf("%s: skipped: %s", p.Domains, p.Skip), false)
			continue
		}
		if !p.Ready() {
			continue
		}
		if err := models.UpdateProxyHost(s.DB, p.updated); err != nil {
			log.Printf("apply proxy defaults: update %d: %v", p.ID, err)
			p.Skip = "could not save: " + err.Error()
			skipped++
			continue
		}
		p.Applied = true
		changed = append(changed, p.updated)
		names := make([]string, len(p.Changes))
		for i, c := range p.Changes {
			names[i] = c.Field
		}
		_ = models.LogActivity(s.DB, serverID, admin.Email, "proxy_defaults_apply", fmt.Sprintf("proxy:%d", p.ID),
			p.Domains+fieldListSuffix(names), true)
	}
	_ = models.LogActivity(s.DB, serverID, admin.Email, "proxy_bulk_defaults", "proxy-hosts",
		fmt.Sprintf("defaults applied to %d proxy host(s), %d skipped", len(changed), skipped), len(changed) > 0 || skipped == 0)
	if len(changed) > 0 {
		resync.synced()
		s.syncChangedProxyHosts(admin.Email, changed)
	}
}

// previewProxyHostsValidate is previewProxyHostValidate for several stored
// hosts changed at once.
func (s *Server) previewProxyHostsValidate(serverID int64, rows []models.ProxyHost) string {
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
	return friendlyCaddyRejection(s.validateProposedConfig(serverID, proxies, redirs, raws, certs), certs)
}

// --- REST API ----------------------------------------------------------------

// applyProxyDefaultsForAPI fills the fields a REST create request did not
// send with the proxy host defaults (within the account limits for a
// non-admin, as the form pre-fills them). A field the request sends, even
// as false, 0 or "", keeps the request's value. The checks that follow in
// the handler apply to the result.
func (s *Server) applyProxyDefaultsForAPI(ph *models.ProxyHost, cu *models.User, body []byte) {
	d := loadProxyDefaults(s.DB)
	if d.Empty() {
		return
	}
	var present map[string]json.RawMessage
	_ = json.NewDecoder(bytes.NewReader(body)).Decode(&present)
	given := apiGivenProxyFields(present)
	start := newProxyHostFromDefaults(d, cu)
	for _, name := range d.Names() {
		if given[name] {
			continue
		}
		if f, ok := proxyDefaultFieldByName(name); ok {
			f.set(ph, f.get(&start))
		}
	}
}

// apiGivenProxyFields returns the ProxyHost fields (by name) that the keys of
// a REST request body set. Keys match like encoding/json matches them, that
// is without regard to case.
func apiGivenProxyFields(present map[string]json.RawMessage) map[string]bool {
	keys := make(map[string]bool, len(present))
	for k := range present {
		keys[strings.ToLower(k)] = true
	}
	out := map[string]bool{}
	typ := reflect.TypeOf(apiProxyHostInput{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if key == "" || key == "-" {
			key = f.Name
		}
		if keys[strings.ToLower(key)] {
			out[f.Name] = true
		}
	}
	return out
}
