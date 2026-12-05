package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// rawProxy is an Advanced route's stored JSON: one route for host whose
// reverse_proxy has the given transport (a JSON object).
func rawProxy(host, transport string) string {
	return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.7:80"}],"transport":` + transport + `}],"terminal":true}`
}

// raw stores an Advanced route.
func (f *laAdv) raw(owner *models.User, label, jsonData string, mod func(*models.RawRoute)) models.RawRoute {
	f.t.Helper()
	rr := models.RawRoute{Label: label, JSONData: jsonData, Enabled: true}
	if mod != nil {
		mod(&rr)
	}
	id, err := models.CreateRawRoute(f.conn, f.sid, owner.ID, &rr)
	if err != nil {
		f.t.Fatal(err)
	}
	got, err := models.GetRawRoute(f.conn, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return *got
}

// buildRaw is one build with Advanced routes, in a guard that notes.
func (f *laAdv) buildRaw(ps []models.ProxyHost, raws ...models.RawRoute) string {
	b, _ := json.Marshal(f.s.buildMergedRoutesG(f.s.newTenantGuard(true), ps, nil, raws))
	return string(b)
}

// T-1081: a local_address in an Advanced route (raw route) is checked at
// sync like a proxy host's: one Caddy would refuse is left out, of that
// route only, and noted once; one that resolves is deployed. Keys are
// matched as Caddy's JSON decoding matches them (case-insensitively, with
// U+017F folding to s), so a "Transport" / "Local_Address" spelling that
// Caddy reads is checked too.
func TestRawRouteLocalAddrCheckedAtSync(t *testing.T) {
	f := newLAAdv(t)
	f.resolve["ok-raw.test"] = true
	bad := f.raw(f.admin, "bad", rawProxy("bad.example.test", `{"protocol":"http","local_address":"nx-raw.test"}`), nil)
	good := f.raw(f.admin, "good", rawProxy("good.example.test", `{"protocol":"http","local_address":"ok-raw.test"}`), nil)
	upper := f.raw(f.admin, "upper", `[{"match":[{"host":["upper.example.test"]}],"Handle":[{"handler":"subroute","Routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.8:80"}],"Transport":{"protocol":"http","Local_Address":"nx-upper.test"}}]}]}]}]`, nil)
	folded := f.raw(f.admin, "folded", rawProxy("folded.example.test", `{"protocol":"http","local_addreſs":"udp/192.0.2.1"}`), nil)
	fcgi := f.raw(f.admin, "fcgi", rawProxy("fcgi.example.test", `{"protocol":"fastcgi","root":"/srv","local_address":"192.0.2.9"}`), nil)
	ip := f.raw(f.admin, "ip", rawProxy("ip.example.test", `{"protocol":"http","local_address":"192.0.2.10"}`), nil)
	raws := []models.RawRoute{bad, good, upper, folded, fcgi, ip}

	out := f.buildRaw(nil, raws...)
	for _, v := range []string{"nx-raw.test", "nx-upper.test", "udp/192.0.2.1", "192.0.2.9", "Local_Address", "local_addreſs"} {
		if strings.Contains(out, v) {
			t.Fatalf("%s deployed: %s", v, out)
		}
	}
	for _, v := range []string{`"local_address":"ok-raw.test"`, `"local_address":"192.0.2.10"`, `"10.0.0.8:80"`, `"protocol":"fastcgi"`, `"root":"/srv"`, `"bad.example.test"`} {
		if !strings.Contains(out, v) {
			t.Fatalf("%s lost: %s", v, out)
		}
	}
	if f.lookups("nx-raw.test") != 1 || f.lookups("ok-raw.test") != 1 || f.lookups("nx-upper.test") != 1 {
		t.Fatalf("lookups: %v", f.asked)
	}
	want := []string{
		`advanced route bad: deployed without local_address "nx-raw.test", the host name does not resolve; its upstream connections use the default source address`,
		`advanced route upper: deployed without local_address "nx-upper.test", the host name does not resolve; its upstream connections use the default source address`,
		`advanced route folded: deployed without local_address "udp/192.0.2.1", it is not an address Caddy accepts; its upstream connections use the default source address`,
		`advanced route fcgi: deployed without local_address "192.0.2.9", its reverse_proxy transport is not http, and only the http transport has a local_address; its upstream connections use the default source address`,
	}
	if got := f.notes("local_address_skipped"); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("skipped notes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The stored row is not changed: the value is deployed once it resolves.
	if got, _ := models.GetRawRoute(f.conn, bad.ID); !strings.Contains(got.JSONData, "nx-raw.test") {
		t.Fatal("stored row changed")
	}
	f.buildRaw(nil, raws...)
	if n := len(f.notes("local_address_skipped")); n != len(want) {
		t.Fatalf("skipped notes after a second sync = %d, want %d", n, len(want))
	}
	f.mu.Lock()
	f.resolve["nx-raw.test"] = true
	f.mu.Unlock()
	out = f.buildRaw(nil, raws...)
	if !strings.Contains(out, `"local_address":"nx-raw.test"`) {
		t.Fatalf("resolving name not deployed: %s", out)
	}
	if got := f.notes("local_address_restored"); len(got) != 1 || got[0] != `advanced route bad: local_address "nx-raw.test" resolves again and is deployed` {
		t.Fatalf("restored notes = %q", got)
	}
	// An edit that removes a value left out clears the state without a
	// restored note, even with another name of the route resolving.
	edited := folded
	edited.JSONData = rawProxy("folded.example.test", `{"protocol":"http","local_address":"192.0.2.11"}`)
	f.buildRaw(nil, edited, good)
	f.s.localAddrMu.Lock()
	_, kept := f.s.localAddrRawDropped[folded.ID]
	f.s.localAddrMu.Unlock()
	if kept || len(f.notes("local_address_restored")) != 1 {
		t.Fatalf("edit to an IP kept the state or wrote a restored note: %q", f.notes("local_address_restored"))
	}
	twoNames := fcgi
	twoNames.JSONData = `[` + rawProxy("fcgi.example.test", `{"protocol":"http","local_address":"ok-raw.test"}`) + `]`
	f.buildRaw(nil, twoNames)
	if len(f.notes("local_address_restored")) != 1 {
		t.Fatalf("a route whose left-out value was edited away wrote a restored note: %q", f.notes("local_address_restored"))
	}
	// Disabling a route clears its state without a restored note.
	off := upper
	off.Enabled = false
	f.s.buildRawListenServersG(f.s.newTenantGuard(true), []models.RawRoute{off})
	f.s.localAddrMu.Lock()
	_, kept = f.s.localAddrRawDropped[upper.ID]
	f.s.localAddrMu.Unlock()
	if kept || len(f.notes("local_address_restored")) != 1 {
		t.Fatal("disabled route kept its state or wrote a restored note")
	}
}

// T-1081: deleting an Advanced route drops its local-address state.
func TestRawRouteLocalAddrStateDroppedOnDelete(t *testing.T) {
	e := newSecEnv(t)
	rr := models.RawRoute{Label: "del", JSONData: rawProxy("del.example.test", `{"protocol":"http","local_address":"nx.test"}`), Enabled: true}
	id, err := models.CreateRawRoute(e.db, 1, e.ids["admin"], &rr)
	if err != nil {
		t.Fatal(err)
	}
	e.s.localAddrMu.Lock()
	e.s.localAddrRawDropped = map[int64][]string{id: {"nx.test"}}
	e.s.localAddrMu.Unlock()
	if rec := e.do(t, "admin", "POST", fmt.Sprintf("/raw-routes/%d/delete", id), url.Values{}); rec.Code != 303 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	e.s.localAddrMu.Lock()
	_, kept := e.s.localAddrRawDropped[id]
	e.s.localAddrMu.Unlock()
	if kept {
		t.Fatal("deleted route kept its state")
	}
}

// T-1081: a non-admin's Advanced route is checked the same way, before
// the tenant rules, and its names count toward the owner's per-sync limit
// with its proxy hosts'.
func TestTenantRawRouteLocalAddrCheckedAndCapped(t *testing.T) {
	f := newLAAdv(t)
	var ps []models.ProxyHost
	for i := 0; i < localAddrOwnerNames-1; i++ {
		n := fmt.Sprintf("t%d.src.test", i)
		f.resolve[n] = true
		ps = append(ps, f.host(f.tenant, fmt.Sprintf("t%d.example.test", i), n, ""))
	}
	nx := f.raw(f.tenant, "tnx", rawProxy("tnx.example.test", `{"protocol":"http","local_address":"nx-traw.test"}`), nil)
	f.resolve["over.src.test"] = true
	over := f.raw(f.tenant, "tover", rawProxy("tover.example.test", `{"protocol":"http","local_address":"over.src.test"}`), nil)
	out := f.buildRaw(ps, nx, over)
	if strings.Contains(out, "nx-traw.test") || strings.Contains(out, "over.src.test") {
		t.Fatalf("tenant's refused value deployed: %s", out)
	}
	if !strings.Contains(out, `"tnx.example.test"`) || !strings.Contains(out, `"tover.example.test"`) {
		t.Fatalf("tenant's routes not deployed without the value: %s", out)
	}
	if f.lookups("over.src.test") != 0 {
		t.Fatal("name over the owner's limit looked up")
	}
	if !strings.Contains(out, `"local_address":"t0.src.test"`) {
		t.Fatalf("tenant's name under the limit not deployed: %s", out)
	}
	got := strings.Join(f.notes("local_address_skipped"), "\n")
	for _, w := range []string{`advanced route tnx: deployed without local_address "nx-traw.test"`, `advanced route tover: deployed without local_address "over.src.test"`} {
		if !strings.Contains(got, w) {
			t.Fatalf("notes:\n%s\nwant one with %s", got, w)
		}
	}
	if n := len(f.notes("tenant_route_skipped")); n != 0 {
		t.Fatalf("tenant routes skipped: %d", n)
	}
}

// T-1081: an Advanced route's names go in the build's ONE batch with the
// proxy hosts', under one deadline, administrators' first; with the sync's
// routes handed over first (batchRaws), the :80 build and the own-listener
// servers look nothing up again.
func TestRawRouteLocalAddrOneBatchAdminFirst(t *testing.T) {
	f := newLAAdv(t)
	oldB, oldW := localAddrBudget, localAddrWorkers
	t.Cleanup(func() { localAddrBudget, localAddrWorkers = oldB, oldW })
	localAddrBudget = time.Second
	f.slow["slow-field.test"] = 4 * time.Second
	f.slow["slow-raw.test"] = 4 * time.Second
	p := f.host(f.admin, "sf.example.test", "slow-field.test", "")
	rr := f.raw(f.admin, "slow", rawProxy("sr.example.test", `{"protocol":"http","local_address":"slow-raw.test"}`), nil)
	start := time.Now()
	out := f.buildRaw([]models.ProxyHost{p}, rr)
	took := time.Since(start)
	if strings.Contains(out, "slow-field.test") || strings.Contains(out, "slow-raw.test") {
		t.Fatalf("name past the deadline deployed: %s", out)
	}
	f.mu.Lock()
	skew := f.started["slow-raw.test"].Sub(f.started["slow-field.test"]).Abs()
	f.mu.Unlock()
	if skew > localAddrBudget/2 {
		t.Fatalf("lookups started %v apart: not one batch", skew)
	}
	if took < localAddrBudget || took > localAddrBudget*8/5 {
		t.Fatalf("build took %v, want about one budget (%v), not two", took, localAddrBudget)
	}

	// Admin first: one worker, a tenant's proxy host listed first, an
	// administrator's Advanced route after it.
	localAddrWorkers = 1
	f.resolve["t-first.test"] = true
	f.resolve["a-raw.test"] = true
	tp := f.host(f.tenant, "tf.example.test", "t-first.test", "")
	ar := f.raw(f.admin, "adm", rawProxy("ar.example.test", `{"protocol":"http","local_address":"a-raw.test"}`), nil)
	f.buildRaw([]models.ProxyHost{tp}, ar)
	f.mu.Lock()
	adminFirst := f.started["a-raw.test"].Before(f.started["t-first.test"])
	f.mu.Unlock()
	if !adminFirst {
		t.Fatal("a tenant's name was looked up before an administrator's")
	}

	// A sync: :80-only and own-listener routes are in the first batch.
	localAddrWorkers = oldW
	for _, n := range []string{"https.test", "plain.test", "listen.test"} {
		f.resolve[n] = true
	}
	https := f.raw(f.admin, "https", rawProxy("h.example.test", `{"protocol":"http","local_address":"https.test"}`), nil)
	plain := f.raw(f.admin, "plain", `[{"match":[{"host":["p.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.7:80"}],"transport":{"protocol":"http","local_address":"plain.test"}}]}]`,
		func(r *models.RawRoute) { r.CaddyfileSrc = "http://p.example.test {\n\treverse_proxy 10.0.0.7:80\n}\n" })
	listen := f.raw(f.admin, "listen", rawProxy("l.example.test", `{"protocol":"http","local_address":"nx-listen.test"}`), func(r *models.RawRoute) { r.Listen = `[":7070"]` })
	raws := []models.RawRoute{https, plain, listen}
	if !rawRouteHTTPOnly(&plain) {
		t.Fatal("fixture: the plain route is not an http:// one")
	}
	g := f.s.newTenantGuard(true)
	g.localAddrs().batchRaws(raws)
	f.s.buildMergedRoutesG(g, nil, nil, httpsRawRoutes(raws))
	for _, n := range []string{"https.test", "plain.test", "nx-listen.test"} {
		if f.lookups(n) != 1 {
			t.Fatalf("%s looked up %d times by the first build, want 1", n, f.lookups(n))
		}
	}
	httpOut, _ := json.Marshal(f.s.buildHTTPRoutesG(g, nil, nil, raws))
	listenOut, _ := json.Marshal(f.s.buildRawListenServersG(g, raws))
	for _, n := range []string{"https.test", "plain.test", "nx-listen.test"} {
		if f.lookups(n) != 1 {
			t.Fatalf("%s looked up again (%d) by a later build", n, f.lookups(n))
		}
	}
	if !strings.Contains(string(httpOut), `"local_address":"plain.test"`) {
		t.Fatalf(":80 build: %s", httpOut)
	}
	if strings.Contains(string(listenOut), "nx-listen.test") || !strings.Contains(string(listenOut), `"l.example.test"`) {
		t.Fatalf("own-listener server: %s", listenOut)
	}
	if got := f.notes("local_address_skipped"); !strings.Contains(strings.Join(got, "\n"), `advanced route listen: deployed without local_address "nx-listen.test"`) {
		t.Fatalf("notes = %q", got)
	}
}

// T-1081: the proxy-host path matches keys as Caddy does too: an Advanced
// config's output with "Routes" / "Handle" / "Transport" /
// "Local_Address" spellings is checked.
func TestAdvancedLocalAddrCaseVariantKeys(t *testing.T) {
	f := newLAAdv(t)
	p := f.host(f.admin, "case.example.test", "", `[{"handler":"intercept","handle_response":[{"Routes":[{"Handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}],"Transport":{"protocol":"http","Local_Address":"nx-case.test"}}]}]}]}]`)
	out := f.build(p)
	if strings.Contains(out, "nx-case.test") || !strings.Contains(out, `"10.0.0.9:80"`) {
		t.Fatalf("case-variant local_address: %s", out)
	}
	if f.lookups("nx-case.test") != 1 {
		t.Fatal("case-variant name not looked up")
	}
}

// T-1081: saving an Advanced route holds its local_address values to
// Caddy's rule, for every account: the save preview no longer reports one
// (the sync leaves it out), so the save does.
func TestRawRouteLocalAddrRefusedAtSave(t *testing.T) {
	f := newLAAdv(t)
	f.resolve["ok-save.test"] = true
	rr := func(transport string) *models.RawRoute {
		return &models.RawRoute{Label: "s", JSONData: rawProxy("s.example.test", transport), Enabled: true}
	}
	for _, c := range []struct{ transport, want string }{
		{`{"protocol":"http","local_address":"nx-save.test"}`, `Advanced route local_address: "nx-save.test" is not a value Caddy accepts`},
		{`{"protocol":"http","local_address":"udp/192.0.2.1"}`, `"udp/192.0.2.1" is not a value Caddy accepts`},
		{`{"protocol":"http","Local_Address":"nx-case.test"}`, `"nx-case.test" is not a value Caddy accepts`},
		{`{"protocol":"fastcgi","root":"/srv","local_address":"192.0.2.9"}`, `"192.0.2.9" is set on a reverse_proxy transport other than http`},
	} {
		for _, who := range []*models.User{f.admin, f.tenant} {
			want := c.want
			if who == f.tenant && strings.Contains(c.transport, "Local_Address") {
				want = `the JSON field name "Local_Address" is not written the way Caddy names its fields` // T-1004: refused first
			}
			if msg := f.s.validateRawRouteForUser(who, rr(c.transport)); !strings.Contains(msg, want) {
				t.Fatalf("%s saving %s: %q, want %q", who.Role, c.transport, msg, want)
			}
		}
	}
	for _, ok := range []string{`{"protocol":"http","local_address":"ok-save.test"}`, `{"protocol":"http","local_address":"tcp4/192.0.2.10:0"}`, `{"protocol":"http"}`} {
		for _, who := range []*models.User{f.admin, f.tenant} {
			if msg := f.s.validateRawRouteForUser(who, rr(ok)); msg != "" {
				t.Fatalf("%s saving %s refused: %q", who.Role, ok, msg)
			}
		}
	}
	// A non-admin may name at most localAddrOwnerNames host names; an
	// administrator any number.
	var many []string
	for i := 0; i <= localAddrOwnerNames; i++ {
		n := fmt.Sprintf("m%d.src.test", i)
		f.resolve[n] = true
		many = append(many, rawProxy(fmt.Sprintf("m%d.example.test", i), `{"protocol":"http","local_address":"`+n+`"}`))
	}
	big := &models.RawRoute{Label: "many", JSONData: "[" + strings.Join(many, ",") + "]", Enabled: true}
	if msg := f.s.validateRawRouteForUser(f.tenant, big); !strings.Contains(msg, "at most") {
		t.Fatalf("tenant with %d names: %q", len(many), msg)
	}
	if msg := f.s.validateRawRouteForUser(f.admin, big); msg != "" {
		t.Fatalf("admin with %d names refused: %q", len(many), msg)
	}
}

// Round 2: an Advanced route's local_address is noted only for the parts
// of the route that are deployed. A part the non-admin rules refuse is
// recorded as tenant_route_skipped only, and a route none of whose parts
// is deployed keeps its local-address state.
func TestRawRouteLocalAddrNotedOnlyForDeployedEntries(t *testing.T) {
	f := newLAAdv(t)
	refusedEntry := func(host, name string) string {
		return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"file_server"},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.7:80"}],"transport":{"protocol":"http","local_address":"` + name + `"}}],"terminal":true}`
	}
	refused := f.raw(f.tenant, "refused", refusedEntry("r.example.test", "nx-refused.test"), nil)
	partial := f.raw(f.tenant, "partial", "["+refusedEntry("p1.example.test", "nx-p1.test")+","+rawProxy("p2.example.test", `{"protocol":"http","local_address":"nx-p2.test"}`)+"]", nil)
	out := f.buildRaw(nil, refused, partial)
	if strings.Contains(out, "r.example.test") || strings.Contains(out, "p1.example.test") || !strings.Contains(out, `"p2.example.test"`) {
		t.Fatalf("fixture: refused parts deployed or the good part not: %s", out)
	}
	want := []string{`advanced route partial: deployed without local_address "nx-p2.test", the host name does not resolve; its upstream connections use the default source address`}
	if got := f.notes("local_address_skipped"); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("skipped notes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n := len(f.notes("tenant_route_skipped")); n != 2 {
		t.Fatalf("tenant_route_skipped notes = %d, want 2", n)
	}
	f.s.localAddrMu.Lock()
	_, kept := f.s.localAddrRawDropped[refused.ID]
	f.s.localAddrMu.Unlock()
	if kept {
		t.Fatal("state recorded for a route not deployed")
	}

	// A route deployed without its value, then refused whole for a while,
	// keeps its state: deployed again with the name still not resolving,
	// it gets no second skipped entry (as T-1085 for a proxy host).
	ok := rawProxy("flip.example.test", `{"protocol":"http","local_address":"nx-flip.test"}`)
	flip := f.raw(f.tenant, "flip", ok, nil)
	f.buildRaw(nil, flip)
	flip.JSONData = refusedEntry("flip.example.test", "nx-flip.test")
	f.buildRaw(nil, flip)
	flip.JSONData = ok
	f.buildRaw(nil, flip)
	n := 0
	for _, d := range f.notes("local_address_skipped") {
		if strings.Contains(d, "advanced route flip:") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("skipped notes for a route refused for a while = %d, want 1", n)
	}
}
