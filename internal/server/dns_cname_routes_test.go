// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #179 follow-up (T-1167): redirections and Advanced routes follow the
// server's DNS default (A or CNAME) exactly like proxy hosts. Every test runs
// for both row types against the in-memory fake provider of
// dns_cname_test.go, through the real router.

// routeKind is one of the two row types under test.
type routeKind struct {
	name  string // subtest name and Activity-log target prefix
	base  string // URL prefix of the row's pages
	table string
	// form is the create/edit form for a row answering names (comma
	// separated), with managed DNS on in the fake zone.
	form func(c *cnameEnv, names string, extra url.Values) url.Values
	// idOf finds a row by the names it was created with.
	idOf string
}

var routeKinds = []routeKind{
	{
		name: "redirect", base: "/redirection-hosts", table: models.DNSTableRedirect,
		idOf: `SELECT id FROM redirection_hosts WHERE domains = ?`,
		form: func(c *cnameEnv, names string, extra url.Values) url.Values {
			v := url.Values{"domains": {names}, "forward_scheme": {"https"}, "forward_domain": {"new.example.org"},
				"forward_http_code": {"301"}, "enabled": {"on"}}
			return withDNSForm(c, v, extra)
		},
	},
	{
		name: "raw", base: "/raw-routes", table: models.DNSTableRaw,
		idOf: `SELECT id FROM raw_routes WHERE label = ?`,
		form: func(c *cnameEnv, names string, extra url.Values) url.Values {
			hosts := `"` + strings.Join(strings.Split(names, ","), `","`) + `"`
			v := url.Values{"label": {names}, "enabled": {"on"},
				"json_data": {`{"match":[{"host":[` + hosts + `]}],"handle":[{"handler":"static_response","body":"x"}]}`}}
			return withDNSForm(c, v, extra)
		},
	},
}

func withDNSForm(c *cnameEnv, v, extra url.Values) url.Values {
	for k, vals := range (url.Values{"dns_provider": {c.dns.id}, "dns_profile_id": {c.profile}, "dns_zone_id": {fakeZoneID},
		"dns_zone_name": {fakeZoneName}, "dns_create_record": {"on"}}) {
		v[k] = vals
	}
	for k, vals := range extra {
		v[k] = vals
	}
	return v
}

// routeRow is a row's DNS columns.
type routeRow struct {
	models.DNSRowState
	RecordType, CNAMETarget string
}

func (c *cnameEnv) routeRow(t *testing.T, k routeKind, id int64) routeRow {
	t.Helper()
	var r routeRow
	if err := c.db.QueryRow(`SELECT dns_provider, dns_zone_id, dns_record_id, dns_managed_type, dns_managed_target, dns_record_problem, dns_record_type, dns_cname_target FROM `+k.table+` WHERE id = ?`, id).
		Scan(&r.Provider, &r.ZoneID, &r.RecordID, &r.ManagedType, &r.ManagedTarget, &r.Problem, &r.RecordType, &r.CNAMETarget); err != nil {
		t.Fatalf("read %s %d: %v", k.name, id, err)
	}
	return r
}

// createRoute posts the create form as who; id is 0 when the save was refused.
func (c *cnameEnv) createRoute(t *testing.T, k routeKind, who, names string, extra url.Values) (int64, *httptest.ResponseRecorder) {
	t.Helper()
	rec := c.do(t, who, http.MethodPost, k.base, k.form(c, names, extra))
	if rec.Code != http.StatusSeeOther {
		return 0, rec
	}
	var id int64
	if err := c.db.QueryRow(k.idOf, names).Scan(&id); err != nil {
		t.Fatalf("created %s not found: %v (%s)", k.name, err, rec.Header().Get("Location"))
	}
	return id, rec
}

func (c *cnameEnv) updateRoute(t *testing.T, k routeKind, who string, id int64, names string, extra url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return c.do(t, who, http.MethodPost, k.base+"/"+strconv.FormatInt(id, 10), k.form(c, names, extra))
}

func wantRouteManaged(t *testing.T, k routeKind, r routeRow, rtype, target string, ids int) {
	t.Helper()
	got := managedRecordSpec(r.ManagedType, r.ManagedTarget)
	if got.Type != rtype || got.Content != target || len(splitDNSRecordIDs(r.RecordID)) != ids {
		t.Fatalf("%s manages %s %q with record IDs %q; want %s %q with %d record(s)", k.name, got.Type, got.Content, r.RecordID, rtype, target, ids)
	}
}

func eachRouteKind(t *testing.T, f func(t *testing.T, k routeKind)) {
	for _, k := range routeKinds {
		k := k
		t.Run(k.name, func(t *testing.T) { f(t, k) })
	}
}

// Every transition on a CNAME-only server (no public IP), then with an IP:
// create, unchanged save, a refused switch to A, CNAME → A, A → CNAME,
// rename, delete. Only the row's own records are ever deleted.
func TestRouteCNAMELifecycleTransitions(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerDefaults(t, "CNAME", "home.example.com", false) // and no public IP at all
		other := c.dns.seed("other.example.com", "A", "198.51.100.7")

		id, rec := c.createRoute(t, k, "admin", "app.example.com", nil)
		if id == 0 {
			t.Fatalf("create on a CNAME-only server refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "create", "create CNAME app.example.com home.example.com")
		r := c.routeRow(t, k, id)
		wantRouteManaged(t, k, r, "CNAME", "home.example.com", 1)
		cnameID := r.RecordID

		if rec := c.updateRoute(t, k, "admin", id, "app.example.com", nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("unchanged save refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "unchanged save")
		if got := c.routeRow(t, k, id).RecordID; got != cnameID {
			t.Fatalf("record IDs changed on an unchanged save: %q → %q", cnameID, got)
		}

		// CNAME → A needs the server IP: refused, and the CNAME stays.
		rec = c.updateRoute(t, k, "admin", id, "app.example.com", url.Values{"dns_record_type": {"A"}})
		if msg := refusal(rec); !strings.Contains(msg, "no public IP") {
			t.Fatalf("CNAME → A without an IP: %d %q", rec.Code, msg)
		}
		wantWrites(t, c.dns, "refused CNAME → A")
		wantRouteManaged(t, k, c.routeRow(t, k, id), "CNAME", "home.example.com", 1)

		c.setServerIP(t, "203.0.113.10")
		if rec := c.updateRoute(t, k, "admin", id, "app.example.com", url.Values{"dns_record_type": {"A"}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("CNAME → A refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "CNAME → A", "delete "+cnameID, "create A app.example.com 203.0.113.10")
		r = c.routeRow(t, k, id)
		wantRouteManaged(t, k, r, "A", "", 1)
		if r.RecordType != "A" {
			t.Fatalf("override not stored: %q", r.RecordType)
		}
		aID := r.RecordID

		// Back to the server default (CNAME): the row's own A record at the
		// name is recognised, removed, and the CNAME written.
		if rec := c.updateRoute(t, k, "admin", id, "app.example.com", url.Values{"dns_record_type": {""}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("A → CNAME refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "A → CNAME", "delete "+aID, "create CNAME app.example.com home.example.com")
		r = c.routeRow(t, k, id)
		wantRouteManaged(t, k, r, "CNAME", "home.example.com", 1)

		// An administrator's per-row target.
		if rec := c.updateRoute(t, k, "admin", id, "app.example.com", url.Values{"dns_cname_target": {"ddns.example.net"}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("target change refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "target change", "delete "+r.RecordID, "create CNAME app.example.com ddns.example.net")
		r = c.routeRow(t, k, id)
		wantRouteManaged(t, k, r, "CNAME", "ddns.example.net", 1)

		// Rename: the old name's record goes, the new one is written.
		if k.name == "raw" {
			// The label is how the test finds the row; keep it.
			form := k.form(c, "app2.example.com", nil)
			form.Set("label", "app.example.com")
			rec = c.do(t, "admin", http.MethodPost, k.base+"/"+strconv.FormatInt(id, 10), form)
		} else {
			rec = c.updateRoute(t, k, "admin", id, "app2.example.com", nil)
		}
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("rename refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "rename", "delete "+r.RecordID, "create CNAME app2.example.com ddns.example.net")
		r = c.routeRow(t, k, id)

		c.do(t, "admin", http.MethodPost, k.base+"/"+strconv.FormatInt(id, 10)+"/delete", url.Values{})
		wantWrites(t, c.dns, "delete", "delete "+r.RecordID)
		recs := c.dns.records()
		if len(recs) != 1 || recs[0].ID != other {
			t.Fatalf("the zone should hold only the record CaddyUI didn't create: %+v", recs)
		}
	})
}

// Apex rules, as for proxy hosts: an inherited CNAME at the apex of a zone
// whose provider can't flatten it becomes an A record when the server has an
// IP, and is refused without one; an explicit CNAME there is refused; a
// flattening provider (Cloudflare) takes it.
func TestRouteCNAMEApexRules(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerDefaults(t, "CNAME", "home.example.net", false)
		_, rec := c.createRoute(t, k, "admin", "example.com", nil)
		if msg := refusal(rec); !strings.Contains(msg, "is the apex of the zone") || !strings.Contains(msg, "no public IP") {
			t.Fatalf("inherited apex CNAME without an IP: %d %q", rec.Code, msg)
		}
		wantWrites(t, c.dns, "refused apex")

		c.setServerIP(t, "203.0.113.10")
		_, rec = c.createRoute(t, k, "admin", "example.com", url.Values{"dns_record_type": {"CNAME"}})
		if msg := refusal(rec); !strings.Contains(msg, "is the apex of the zone") {
			t.Fatalf("explicit apex CNAME: %d %q", rec.Code, msg)
		}
		wantWrites(t, c.dns, "refused explicit apex CNAME")

		id, rec := c.createRoute(t, k, "admin", "example.com", nil)
		if id == 0 {
			t.Fatalf("inherited apex CNAME with an IP: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "apex fallback", "create A example.com 203.0.113.10")
		wantRouteManaged(t, k, c.routeRow(t, k, id), "A", "", 1)
		// The form says why.
		body := c.do(t, "admin", http.MethodGet, k.base+"/"+strconv.FormatInt(id, 10)+"/edit", nil).Body.String()
		if !strings.Contains(body, `id="dns-record-note"`) || !strings.Contains(body, "apex of its zone") {
			t.Fatal("the edit form does not explain the apex fallback")
		}

		cf := newCNAMEEnv(t, fakeDNSApex)
		cf.setServerDefaults(t, "CNAME", "home.example.net", false)
		id, rec = cf.createRoute(t, k, "admin", "example.com", url.Values{"dns_record_type": {"CNAME"}})
		if id == 0 {
			t.Fatalf("apex CNAME on a flattening provider: %s", refusal(rec))
		}
		wantWrites(t, cf.dns, "flattened apex", "create CNAME example.com home.example.net")
	})
}

// A CNAME is refused while a name holds a record CaddyUI didn't create; the
// message names its type, never its content; nothing is written.
func TestRouteCNAMEConflictRefusedAndOwnershipKept(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerDefaults(t, "CNAME", "home.example.com", false)
		c.dns.seed("www.example.com", "TXT", "secret-verification-token")
		id, rec := c.createRoute(t, k, "admin", "www.example.com", nil)
		msg := refusal(rec)
		if id != 0 || !strings.Contains(msg, "already has a TXT record that CaddyUI doesn't recognise") {
			t.Fatalf("CNAME next to a foreign TXT: id %d %q", id, msg)
		}
		if strings.Contains(rec.Body.String(), "secret-verification-token") {
			t.Fatal("the refusal leaks the foreign record's content")
		}
		wantWrites(t, c.dns, "refused conflict")

		// The lookup failing refuses too (no blind CNAME).
		c.dns.findErr = errors.New("lookup down")
		if id, rec := c.createRoute(t, k, "admin", "api.example.com", nil); id != 0 || !strings.Contains(refusal(rec), "Could not check the existing DNS records") {
			t.Fatalf("lookup failure: id %d %q", id, refusal(rec))
		}
		c.dns.findErr = nil
		wantWrites(t, c.dns, "refused lookup failure")
	})
}

// Changing a server's default re-points the rows that inherit it, leaves the
// ones that override it alone, and keeps (with a stored, listed problem) the
// ones whose new record can't be written.
func TestRouteCNAMERepointOnServerDefaultChange(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerIP(t, "203.0.113.10")
		c.setServerDefaults(t, "CNAME", "home.example.com", false)
		inherit, rec := c.createRoute(t, k, "admin", "a.example.com", nil)
		if inherit == 0 {
			t.Fatal(refusal(rec))
		}
		pinned, rec := c.createRoute(t, k, "admin", "b.example.com", url.Values{"dns_record_type": {"A"}})
		if pinned == 0 {
			t.Fatal(refusal(rec))
		}
		blocked, rec := c.createRoute(t, k, "admin", "c.example.com", url.Values{"dns_record_type": {"A"}})
		if blocked == 0 {
			t.Fatal(refusal(rec))
		}
		c.dns.take()
		// c follows the default again; a foreign record will stop its CNAME.
		if _, err := c.db.Exec(`UPDATE `+k.table+` SET dns_record_type = '' WHERE id = ?`, blocked); err != nil {
			t.Fatal(err)
		}
		c.setServerDefaults(t, "A", "", false)
		c.s.dnsReconcileServerRecords(1, "admin")
		// The inheriting row goes to A; c already is A (its records match).
		inh := c.routeRow(t, k, inherit)
		wantRouteManaged(t, k, inh, "A", "", 1)
		c.dns.take()

		c.dns.seed("c.example.com", "MX", "mail.example.com")
		c.setServerDefaults(t, "CNAME", "home2.example.com", false)
		c.s.dnsReconcileServerRecords(1, "admin")
		wantRouteManaged(t, k, c.routeRow(t, k, inherit), "CNAME", "home2.example.com", 1)
		wantRouteManaged(t, k, c.routeRow(t, k, pinned), "A", "", 1)
		bl := c.routeRow(t, k, blocked)
		wantRouteManaged(t, k, bl, "A", "", 1)
		if !strings.Contains(bl.Problem, "Not re-pointed") || !strings.Contains(bl.Problem, "MX record") {
			t.Fatalf("kept-back row's problem = %q", bl.Problem)
		}
		got := c.dns.take()
		for _, w := range writes(got) {
			if strings.Contains(w, "c.example.com") || strings.Contains(w, "b.example.com") {
				t.Fatalf("re-point touched a row it must leave: %q", got)
			}
		}
		target := k.name + ":" + strconv.FormatInt(inherit, 10)
		found := false
		for _, a := range c.activity(t, "dns_repoint") {
			found = found || strings.HasPrefix(a, target+"|1|")
		}
		if !found {
			t.Fatalf("no re-point entry for %s in %q", target, c.activity(t, "dns_repoint"))
		}
		// Settings → DNS lists the kept-back row with a link to its own form.
		listed := false
		for _, p := range c.s.dnsRecordProblemsByServer()[1] {
			listed = listed || (p.ID == blocked && p.EditURL == k.base+"/"+strconv.FormatInt(blocked, 10)+"/edit")
		}
		if !listed {
			t.Fatalf("kept-back %s not listed: %+v", k.name, c.s.dnsRecordProblemsByServer())
		}
	})
}

// An IP change moves A records and leaves CNAMEs alone — redirections'
// A records included (they were never moved before T-1167).
func TestRouteCNAMEIPRetargetLeavesCNAMEs(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerIP(t, "203.0.113.10")
		c.setServerDefaults(t, "CNAME", "home.example.com", false)
		cn, _ := c.createRoute(t, k, "admin", "cn.example.com", nil)
		a, _ := c.createRoute(t, k, "admin", "a.example.com", url.Values{"dns_record_type": {"A"}})
		if cn == 0 || a == 0 {
			t.Fatal("setup refused")
		}
		aID := c.routeRow(t, k, a).RecordID
		c.dns.take()
		c.s.dnsUpdateAllRecords(1, "203.0.113.10", "203.0.113.20")
		wantWrites(t, c.dns, "retarget", "delete "+aID, "create A a.example.com 203.0.113.20")
		wantRouteManaged(t, k, c.routeRow(t, k, cn), "CNAME", "home.example.com", 1)
		wantRouteManaged(t, k, c.routeRow(t, k, a), "A", "", 1)
	})
}

// A record that can't be removed stays on the row with a problem, nothing
// new is written next to it, and the next save retries.
func TestRouteCNAMEFailedDeleteKeepsIDsAndRetries(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerIP(t, "203.0.113.10")
		id, rec := c.createRoute(t, k, "admin", "app.example.com", nil)
		if id == 0 {
			t.Fatal(refusal(rec))
		}
		aID := c.routeRow(t, k, id).RecordID
		c.dns.take()
		c.dns.deleteErr = errors.New("provider down")
		if rec := c.updateRoute(t, k, "admin", id, "app.example.com", url.Values{"dns_record_type": {"CNAME"}, "dns_cname_target": {"ddns.example.net"}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("save refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "failed delete", "delete "+aID)
		r := c.routeRow(t, k, id)
		if r.RecordID != aID || r.Problem == "" || r.ManagedType != "A" {
			t.Fatalf("after a failed delete: %+v", r)
		}
		found := false
		for _, a := range c.activity(t, "dns_record") {
			found = found || strings.HasPrefix(a, k.name+":"+strconv.FormatInt(id, 10)+"|0|")
		}
		if !found {
			t.Fatalf("the problem is not in the Activity log: %q", c.activity(t, "dns_record"))
		}
		body := c.do(t, "admin", http.MethodGet, k.base+"/"+strconv.FormatInt(id, 10)+"/edit", nil).Body.String()
		if !strings.Contains(body, `id="dns-record-problem"`) {
			t.Fatal("the edit form does not show the problem")
		}
		c.dns.deleteErr = nil
		if rec := c.updateRoute(t, k, "admin", id, "app.example.com", nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("retry save refused: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "retry", "delete "+aID, "create CNAME app.example.com ddns.example.net")
		r = c.routeRow(t, k, id)
		wantRouteManaged(t, k, r, "CNAME", "ddns.example.net", 1)
		if r.Problem != "" {
			t.Fatalf("problem not cleared: %q", r.Problem)
		}
	})
}

// The proxy-host permission model: a non-admin never sets a target (a forged
// one is ignored), picks the type only where the server allows it, and an
// administrator's target on their row survives their saves.
func TestRouteCNAMEPermissions(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerDefaults(t, "CNAME", "home.example.com", false) // no IP: type A can't be written
		id, rec := c.createRoute(t, k, "alice", "t.example.com", url.Values{"dns_record_type": {"A"}, "dns_cname_target": {"evil.example.org"}})
		if id == 0 {
			t.Fatalf("tenant create: %s", refusal(rec))
		}
		r := c.routeRow(t, k, id)
		if r.RecordType != "" || r.CNAMETarget != "" {
			t.Fatalf("tenant's forged type/target stored: %q %q", r.RecordType, r.CNAMETarget)
		}
		wantRouteManaged(t, k, r, "CNAME", "home.example.com", 1)
		body := c.do(t, "alice", http.MethodGet, k.base+"/"+strconv.FormatInt(id, 10)+"/edit", nil).Body.String()
		if strings.Contains(body, `name="dns_cname_target"`) || strings.Contains(body, `name="dns_record_type"`) || !strings.Contains(body, `id="dns-record-type-fixed"`) {
			t.Fatal("the tenant form offers controls the tenant may not use")
		}

		// An administrator's target on the tenant's row stays through the
		// tenant's saves, whatever they post.
		if rec := c.updateRoute(t, k, "admin", id, "t.example.com", url.Values{"dns_cname_target": {"ddns.example.net"}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("admin target: %s", refusal(rec))
		}
		c.dns.take()
		if rec := c.updateRoute(t, k, "alice", id, "t.example.com", url.Values{"dns_cname_target": {""}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("tenant save: %s", refusal(rec))
		}
		wantWrites(t, c.dns, "tenant save keeps the target")
		if r = c.routeRow(t, k, id); r.CNAMETarget != "ddns.example.net" {
			t.Fatalf("tenant save changed the target: %q", r.CNAMETarget)
		}

		// With the server's permission the tenant picks the type.
		c.setServerIP(t, "203.0.113.10")
		c.setServerDefaults(t, "CNAME", "home.example.com", true)
		body = c.do(t, "alice", http.MethodGet, k.base+"/"+strconv.FormatInt(id, 10)+"/edit", nil).Body.String()
		if !strings.Contains(body, `name="dns_record_type"`) || strings.Contains(body, `name="dns_cname_target"`) {
			t.Fatal("with tenant choice the form must offer the type, never the target")
		}
		if rec := c.updateRoute(t, k, "alice", id, "t.example.com", url.Values{"dns_record_type": {"A"}, "dns_cname_target": {"evil.example.org"}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("tenant type change: %s", refusal(rec))
		}
		r = c.routeRow(t, k, id)
		if r.RecordType != "A" || r.CNAMETarget != "ddns.example.net" {
			t.Fatalf("tenant type change stored %q %q", r.RecordType, r.CNAMETarget)
		}
		wantRouteManaged(t, k, r, "A", "", 1)
		// An unknown type is a form error.
		if rec := c.updateRoute(t, k, "admin", id, "t.example.com", url.Values{"dns_record_type": {"MX"}}); !strings.Contains(refusal(rec), "Unknown DNS record type") {
			t.Fatalf("unknown type: %q", refusal(rec))
		}
	})
}

// Review round 2 lesson: record data and problems are text. A problem
// holding markup is escaped on the edit form (and the Advanced-route
// deploying page), never rendered.
func TestRouteCNAMEProblemIsEscaped(t *testing.T) {
	eachRouteKind(t, func(t *testing.T, k routeKind) {
		c := newCNAMEEnv(t, fakeDNSCNAME)
		c.setServerIP(t, "203.0.113.10")
		id, rec := c.createRoute(t, k, "admin", "x.example.com", nil)
		if id == 0 {
			t.Fatal(refusal(rec))
		}
		const evil = `<img src=x onerror=alert(1)>`
		if err := models.SetDNSRecordProblem(c.db, k.table, id, evil); err != nil {
			t.Fatal(err)
		}
		pages := []string{k.base + "/" + strconv.FormatInt(id, 10) + "/edit"}
		if k.name == "raw" {
			pages = append(pages, k.base+"/"+strconv.FormatInt(id, 10)+"/deploying")
		}
		for _, page := range pages {
			body := c.do(t, "admin", http.MethodGet, page, nil).Body.String()
			if strings.Contains(body, evil) || !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") {
				t.Fatalf("%s: the problem is not escaped", page)
			}
		}
	})
}

// A redirection clone carries none of the source's record state; a fleet
// copy of either row type carries none of it either.
func TestRouteCNAMECloneAndFleetCopyCarryNone(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	k := routeKinds[0]
	id, rec := c.createRoute(t, k, "admin", "src.example.com", url.Values{"dns_record_type": {"CNAME"}, "dns_cname_target": {"ddns.example.net"}})
	if id == 0 {
		t.Fatal(refusal(rec))
	}
	if rec := c.do(t, "admin", http.MethodPost, k.base+"/"+strconv.FormatInt(id, 10)+"/clone", url.Values{}); rec.Code != http.StatusSeeOther {
		t.Fatalf("clone: %d", rec.Code)
	}
	var cloneID int64
	if err := c.db.QueryRow(`SELECT id FROM redirection_hosts WHERE id != ?`, id).Scan(&cloneID); err != nil {
		t.Fatal(err)
	}
	if r := c.routeRow(t, k, cloneID); r.RecordID != "" || r.ManagedType != "" || r.ManagedTarget != "" || r.Problem != "" || r.RecordType != "" || r.CNAMETarget != "" {
		t.Fatalf("clone carries DNS record state: %+v", r)
	}

	s, src, dst := newFleetSyncTestServer(t)
	rid, err := models.CreateRedirectionHost(s.DB, src, 0, &models.RedirectionHost{Domains: "f.example.com", ForwardDomain: "n.example.org", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	rawID, err := models.CreateRawRoute(s.DB, src, 0, &models.RawRoute{Label: "f", JSONData: `{"match":[{"host":["f2.example.com"]}],"handle":[{"handler":"static_response","body":"x"}]}`, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		table string
		id    int64
	}{{models.DNSTableRedirect, rid}, {models.DNSTableRaw, rawID}} {
		if err := models.SetDNSRecordPrefs(s.DB, x.table, x.id, "CNAME", "ddns.example.net"); err != nil {
			t.Fatal(err)
		}
		if err := models.UpdateDNSManagedRecord(s.DB, x.table, x.id, "cloudflare", "z", "example.com", "rec-1", "CNAME", "ddns.example.net", "p"); err != nil {
			t.Fatal(err)
		}
	}
	rh, _ := models.GetRedirectionHost(s.DB, rid)
	res, err := s.upsertFleetRedirectionHost(src, dst, *rh, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := models.GetRedirectionHost(s.DB, res.ID)
	if st := got.DNSState(); st.RecordID != "" || st.ManagedType != "" || st.Problem != "" || got.DNSRecordType != "" || got.DNSCNAMETarget != "" {
		t.Fatalf("fleet copy of a redirection carries DNS record state: %+v %q %q", st, got.DNSRecordType, got.DNSCNAMETarget)
	}
	rr, _ := models.GetRawRoute(s.DB, rawID)
	res, err = s.upsertFleetRawRoute(src, dst, *rr, 0)
	if err != nil {
		t.Fatal(err)
	}
	gotRaw, _ := models.GetRawRoute(s.DB, res.ID)
	if st := gotRaw.DNSState(); st.RecordID != "" || st.ManagedType != "" || st.Problem != "" || gotRaw.DNSRecordType != "" || gotRaw.DNSCNAMETarget != "" {
		t.Fatalf("fleet copy of an Advanced route carries DNS record state: %+v", st)
	}
}

// The DDNS-name guard counts targets set on redirections and Advanced routes.
func TestRouteCNAMETargetsAreDDNSNames(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	k := routeKinds[1]
	if id, rec := c.createRoute(t, k, "admin", "adv.example.com", url.Values{"dns_record_type": {"CNAME"}, "dns_cname_target": {"adv-ddns.example.com"}}); id == 0 {
		t.Fatal(refusal(rec))
	}
	_, rec := c.createRoute(t, routeKinds[0], "alice", "adv-ddns.example.com", nil)
	if !strings.Contains(refusal(rec), "is a CNAME target other hosts point at") {
		t.Fatalf("tenant record at an Advanced route's target: %q", refusal(rec))
	}
}
