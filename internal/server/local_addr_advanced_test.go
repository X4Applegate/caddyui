package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1046: a transport.local_address that a proxy host's Advanced config
// merges into its reverse_proxy is checked at sync like the field: left out
// when its host name does not resolve, deployed when it does.
func TestAdvancedConfigLocalAddrCheckedAtSync(t *testing.T) {
	s, conn, sid, _, admin, _ := newRound12Fixture(t, "", func(string) (int, string) {
		return 200, `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["adv.example.test"]}],"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","local_address":"adv-src.example.test"}}],"terminal":true}]}}}}}}`
	})
	resolves := false
	calls := 0
	old := localAddrLookup
	localAddrLookup = func(n caddy.LocalAddrName) error {
		h := n.String()
		calls++
		if h != "adv-src.example.test" {
			t.Fatalf("looked up %q", h)
		}
		if resolves {
			return nil
		}
		return errors.New("no such host")
	}
	t.Cleanup(func() { localAddrLookup = old })

	p := models.ProxyHost{Domains: "adv.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true,
		AdvancedConfig: "reverse_proxy {\n\ttransport http {\n\t\tlocal_address adv-src.example.test\n\t}\n}\n"}
	id, err := models.CreateProxyHost(conn, sid, admin.ID, &p)
	if err != nil {
		t.Fatal(err)
	}
	build := func() string {
		got, _ := models.GetProxyHost(conn, id)
		return deployedJSON(s.buildMergedRoutesG(s.newTenantGuard(true), []models.ProxyHost{*got}, nil, nil))
	}
	count := func(action string) int {
		var n int
		_ = conn.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = ?`, action).Scan(&n)
		return n
	}

	out := build()
	if strings.Contains(out, "adv-src.example.test") {
		t.Fatalf("unresolvable Advanced local_address deployed: %s", out)
	}
	if !strings.Contains(out, `"protocol":"http"`) {
		t.Fatalf("rest of the Advanced transport lost: %s", out)
	}
	if calls != 1 {
		t.Fatalf("lookups = %d, want 1", calls)
	}
	build()
	if n := count("local_address_skipped"); n != 1 {
		t.Fatalf("skipped notes = %d, want 1", n)
	}
	resolves = true
	out = build()
	if !strings.Contains(out, `"local_address":"adv-src.example.test"`) {
		t.Fatalf("resolving Advanced local_address not deployed: %s", out)
	}
	if n := count("local_address_restored"); n != 1 {
		t.Fatalf("restored notes = %d, want 1", n)
	}
}

// laAdv is a fixture for the T-1046 review tests: each proxy host's
// Advanced config carries a marker, and the fake adapter answers it with
// the handlers registered for that marker.
type laAdv struct {
	t      *testing.T
	s      *Server
	conn   *sql.DB
	sid    int64
	admin  *models.User
	tenant *models.User

	mu      sync.Mutex
	handles map[string]string // marker -> adapted "handle" JSON
	resolve map[string]bool   // names that resolve
	slow    map[string]time.Duration
	asked   map[string]int
	started map[string]time.Time
}

func newLAAdv(t *testing.T) *laAdv {
	f := &laAdv{t: t, handles: map[string]string{}, resolve: map[string]bool{}, slow: map[string]time.Duration{}, asked: map[string]int{}, started: map[string]time.Time{}}
	f.s, f.conn, f.sid, _, f.admin, f.tenant = newRound12Fixture(t, "", func(body string) (int, string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for marker, h := range f.handles {
			if strings.Contains(body, marker) {
				return 200, `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["x.example.test"]}],"handle":` + h + `,"terminal":true}]}}}}}}`
			}
		}
		return 400, `{"error":"no such case"}`
	})
	old := localAddrLookup
	localAddrLookup = func(n caddy.LocalAddrName) error {
		h := n.String()
		f.mu.Lock()
		f.asked[h]++
		f.started[h] = time.Now()
		ok, d := f.resolve[h], f.slow[h]
		f.mu.Unlock()
		time.Sleep(d)
		if ok {
			return nil
		}
		return errors.New("no such host")
	}
	t.Cleanup(func() { localAddrLookup = old })
	return f
}

// host stores a proxy host whose Advanced config adapts to handle.
func (f *laAdv) host(owner *models.User, domain, field, handle string) models.ProxyHost {
	f.t.Helper()
	marker := "x-case-" + strings.ReplaceAll(domain, ".", "-")
	f.mu.Lock()
	f.handles[marker] = handle
	f.mu.Unlock()
	p := models.ProxyHost{Domains: domain, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true,
		UpstreamLocalAddr: field, AdvancedConfig: "header X-Case " + marker + "\n"}
	if handle == "" {
		p.AdvancedConfig = ""
	}
	id, err := models.CreateProxyHost(f.conn, f.sid, owner.ID, &p)
	if err != nil {
		f.t.Fatal(err)
	}
	got, err := models.GetProxyHost(f.conn, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return *got
}

func (f *laAdv) build(ps ...models.ProxyHost) string {
	b, _ := json.Marshal(f.s.buildMergedRoutesG(f.s.newTenantGuard(true), ps, nil, nil))
	return string(b)
}

func (f *laAdv) notes(action string) []string {
	rows, err := f.conn.Query(`SELECT detail FROM activity_log WHERE action = ? ORDER BY id`, action)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		_ = rows.Scan(&d)
		out = append(out, d)
	}
	return out
}

func (f *laAdv) lookups(h string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked[h]
}

// laOverride is adapted output whose reverse_proxy block (merged into the
// host's own) sets transport.local_address to v (a JSON value).
func laOverride(v string) string {
	return `[{"handler":"reverse_proxy","transport":{"protocol":"http","local_address":` + v + `}}]`
}

// laIntercept is adapted output with an intercept whose handle_response
// proxies with local_address name.
func laIntercept(name string) string {
	return `[{"handler":"intercept","handle_response":[{"match":{"status_code":[404]},"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}],"transport":{"protocol":"http","local_address":"` + name + `"}}]}]}]}]`
}

// T-1046 review (1): a value Caddy refuses whatever DNS says is left out at
// sync, without a lookup, and refused at save.
func TestAdvancedLocalAddrMalformedLeftOutAndRefusedAtSave(t *testing.T) {
	f := newLAAdv(t)
	bad := []string{`"udp/127.0.0.1"`, `"127.0.0.1:80-90"`, `"bad_name.invalid"`, `7`}
	var ps []models.ProxyHost
	for i, v := range bad {
		ps = append(ps, f.host(f.admin, fmt.Sprintf("m%d.example.test", i), "", laOverride(v)))
	}
	out := f.build(ps...)
	for _, v := range []string{"udp/127.0.0.1", "127.0.0.1:80-90", "bad_name", `"local_address":7`} {
		if strings.Contains(out, v) {
			t.Fatalf("%s deployed: %s", v, out)
		}
	}
	if len(f.asked) != 0 {
		t.Fatalf("malformed values looked up: %v", f.asked)
	}
	notes := f.notes("local_address_skipped")
	if len(notes) != len(bad) {
		t.Fatalf("skipped notes = %q", notes)
	}
	if want := `proxy host m0.example.test: deployed without local_address "udp/127.0.0.1" from its Advanced config, it is not an address Caddy accepts; its upstream connections use the default source address`; notes[0] != want {
		t.Fatalf("note = %q\nwant %q", notes[0], want)
	}

	// At save, the same rule as the Upstream Local Address field.
	for i, p := range ps[:3] {
		msg := f.s.validateProxyAdvanced(f.s.Caddy, &p)
		if !strings.Contains(msg, "is not a value Caddy accepts") || !strings.Contains(msg, strings.Trim(bad[i], `"`)) {
			t.Fatalf("save of %s: %q", bad[i], msg)
		}
	}
	nx := f.host(f.admin, "nx.example.test", "", laIntercept("nx-save.test"))
	if msg := f.s.validateProxyAdvanced(f.s.Caddy, &nx); !strings.Contains(msg, `"nx-save.test" is not a value Caddy accepts`) {
		t.Fatalf("save of an unresolvable nested name: %q", msg)
	}
	f.resolve["ok-save.test"] = true
	for _, h := range []string{laIntercept("ok-save.test"), laOverride(`"192.0.2.10"`)} {
		ok := f.host(f.admin, fmt.Sprintf("ok%d.example.test", len(h)), "", h)
		if msg := f.s.validateProxyAdvanced(f.s.Caddy, &ok); msg != "" {
			t.Fatalf("save of a good value refused: %q", msg)
		}
	}
}

// T-1046 review (2): a reverse_proxy nested in the merged block's
// handle_response, or in an intercept's, is checked too.
func TestAdvancedLocalAddrNestedHandleResponseAndIntercept(t *testing.T) {
	f := newLAAdv(t)
	f.resolve["ok-main.test"] = true
	f.resolve["ok-hr.test"] = true
	h := `[{"handler":"intercept","handle_response":[{"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}],"transport":{"protocol":"http","local_address":"nx-int.test"}}]}]}]},
	 {"handler":"reverse_proxy","transport":{"protocol":"http","local_address":"ok-main.test"},"handle_response":[{"routes":[{"handle":[
	   {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.6:80"}],"transport":{"protocol":"http","local_address":"nx-hr.test"}},
	   {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.7:80"}],"transport":{"protocol":"http","local_address":"ok-hr.test"}}]}]}]}]`
	p := f.host(f.admin, "n.example.test", "", h)
	out := f.build(p)
	for _, v := range []string{"nx-int.test", "nx-hr.test"} {
		if strings.Contains(out, v) {
			t.Fatalf("unresolvable nested %s deployed: %s", v, out)
		}
	}
	for _, v := range []string{`"local_address":"ok-main.test"`, `"local_address":"ok-hr.test"`, `"10.0.0.9:80"`, `"10.0.0.6:80"`} {
		if !strings.Contains(out, v) {
			t.Fatalf("%s lost: %s", v, out)
		}
	}
	for _, n := range []string{"nx-int.test", "nx-hr.test", "ok-main.test", "ok-hr.test"} {
		if f.lookups(n) != 1 {
			t.Fatalf("%s looked up %d times, want 1", n, f.lookups(n))
		}
	}
	if got, want := f.notes("local_address_skipped"), `proxy host n.example.test: deployed without local_address "nx-int.test" from its Advanced config (and 1 more), the host name does not resolve; its upstream connections use the default source address`; len(got) != 1 || got[0] != want {
		t.Fatalf("notes = %q\nwant %q", got, want)
	}
}

// T-1046 review (5): with the field and Advanced config both setting a
// local_address, each note names the setting it is about, and an Advanced
// value that replaces the field's is the only one that counts.
func TestLocalAddrFieldPlusAdvancedNotes(t *testing.T) {
	f := newLAAdv(t)
	for _, n := range []string{"ok-adv.test", "ok-field.test", "ok-adv2.test"} {
		f.resolve[n] = true
	}
	a := f.host(f.admin, "a.example.test", "nx-field.test", laOverride(`"ok-adv.test"`))
	b := f.host(f.admin, "b.example.test", "ok-field.test", laOverride(`"nx-adv.test"`))
	c := f.host(f.admin, "c.example.test", "ok-field.test", laIntercept("nx-adv2.test"))
	d := f.host(f.admin, "d.example.test", "nx-field2.test", laIntercept("ok-adv2.test"))
	route := func(out, host string) string {
		var rs []any
		if err := json.Unmarshal([]byte(out), &rs); err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			if strings.Contains(deployedJSON(r.(map[string]any)["match"]), `"`+host+`"`) {
				return deployedJSON(r)
			}
		}
		t.Fatalf("no route for %s: %s", host, out)
		return ""
	}
	out := f.build(a, b, c, d)
	if ra := route(out, "a.example.test"); !strings.Contains(ra, `"local_address":"ok-adv.test"`) || strings.Contains(ra, "nx-field.test") {
		t.Fatalf("a: %s", ra)
	}
	if f.lookups("nx-field.test") != 0 {
		t.Fatal("a field value replaced by Advanced config was looked up")
	}
	if rb := route(out, "b.example.test"); strings.Contains(rb, "local_address") {
		t.Fatalf("b: an Advanced value left out must fall back to the default source address, not the field: %s", rb)
	}
	if rc := route(out, "c.example.test"); !strings.Contains(rc, `"local_address":"ok-field.test"`) || strings.Contains(rc, "nx-adv2.test") {
		t.Fatalf("c: %s", rc)
	}
	if rd := route(out, "d.example.test"); !strings.Contains(rd, `"local_address":"ok-adv2.test"`) || strings.Contains(rd, "nx-field2.test") {
		t.Fatalf("d: %s", rd)
	}
	want := []string{
		`proxy host b.example.test: deployed without local_address "nx-adv.test" from its Advanced config, the host name does not resolve; its upstream connections use the default source address`,
		`proxy host c.example.test: deployed without local_address "nx-adv2.test" from its Advanced config, the host name does not resolve; its upstream connections use the default source address`,
		`proxy host d.example.test: deployed without its Upstream Local Address, the host name does not resolve`,
	}
	if got := f.notes("local_address_skipped"); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("skipped notes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	f.mu.Lock()
	f.resolve["nx-adv.test"] = true
	f.resolve["nx-field2.test"] = true
	f.mu.Unlock()
	out = f.build(a, b, c, d)
	if rb := route(out, "b.example.test"); !strings.Contains(rb, `"local_address":"nx-adv.test"`) {
		t.Fatalf("b not restored: %s", rb)
	}
	want = []string{
		`proxy host b.example.test: local_address "nx-adv.test" from its Advanced config resolves again and is deployed`,
		`proxy host d.example.test: Upstream Local Address resolves again and is deployed`,
	}
	if got := f.notes("local_address_restored"); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("restored notes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// T-1046 review (4), T-1082: when Advanced config sets a transport other
// than http (fastcgi), it replaces the generated transport whole, the
// field's local_address with it: Caddy refuses the key under fastcgi. As
// nothing is left out of a transport Caddy loads, nothing is noted.
func TestFieldLocalAddrUnderAdvancedFastCGILeftOut(t *testing.T) {
	f := newLAAdv(t)
	p := f.host(f.admin, "fcgi.example.test", "192.0.2.7", `[{"handler":"reverse_proxy","transport":{"protocol":"fastcgi","root":"/srv"}}]`)
	out := f.build(p)
	if strings.Contains(out, "192.0.2.7") || !strings.Contains(out, `"transport":{"protocol":"fastcgi","root":"/srv"}`) {
		t.Fatalf("fastcgi transport: %s", out)
	}
	if got := f.notes("local_address_skipped"); len(got) != 0 {
		t.Fatalf("notes = %q", got)
	}
	// A local_address under fastcgi that the sync does see (an Advanced
	// route's, say) is still left out and noted: see
	// TestRawRouteLocalAddrCheckedAtSync. An IP literal under http stays.
	q := f.host(f.admin, "ip.example.test", "192.0.2.8", "")
	if out := f.build(q); !strings.Contains(out, `"local_address":"192.0.2.8"`) {
		t.Fatalf("IP literal dropped: %s", out)
	}
}

// T-1046 review (1, 6): a non-admin owner's Advanced local_address is
// checked the same way, and the owner's per-sync name limit counts field
// and Advanced names together.
func TestTenantAdvancedLocalAddrCheckedAndCapped(t *testing.T) {
	f := newLAAdv(t)
	var ps []models.ProxyHost
	ps = append(ps, f.host(f.tenant, "tnx.example.test", "", laOverride(`"nx-tenant.test"`)))
	for i := 0; i < localAddrOwnerNames-1; i++ {
		n := fmt.Sprintf("t%d.src.test", i)
		f.resolve[n] = true
		ps = append(ps, f.host(f.tenant, fmt.Sprintf("t%d.example.test", i), n, ""))
	}
	f.resolve["t-over.src.test"] = true
	ps = append(ps, f.host(f.tenant, "tover.example.test", "", laIntercept("t-over.src.test")))
	f.resolve["admin.src.test"] = true
	ps = append(ps, f.host(f.admin, "adm.example.test", "", laIntercept("admin.src.test")))
	out := f.build(ps...)
	if !strings.Contains(out, `"local_address":"t0.src.test"`) || !strings.Contains(out, `"local_address":"admin.src.test"`) {
		t.Fatalf("names under the limit not deployed: %s", out)
	}
	if strings.Contains(out, "nx-tenant.test") {
		t.Fatal("tenant's unresolvable Advanced name deployed")
	}
	if strings.Contains(out, "t-over.src.test") || f.lookups("t-over.src.test") != 0 {
		t.Fatalf("name over the owner's limit deployed or looked up (%d)", f.lookups("t-over.src.test"))
	}
	got := strings.Join(f.notes("local_address_skipped"), "\n")
	for _, want := range []string{
		`proxy host tnx.example.test: deployed without local_address "nx-tenant.test" from its Advanced config, the host name does not resolve`,
		`proxy host tover.example.test: deployed without local_address "t-over.src.test" from its Advanced config, the host name does not resolve`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("notes:\n%s\nwant one with:\n%s", got, want)
		}
	}
	// At save, a non-admin's text may name at most the per-sync limit.
	var many []string
	for i := 0; i <= localAddrOwnerNames; i++ {
		many = append(many, fmt.Sprintf(`{"handler":"intercept","handle_response":[{"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}],"transport":{"protocol":"http","local_address":"m%d.src.test"}}]}]}]}`, i))
	}
	if msg := advancedLocalAddrProblem(mustJSONArray(t, "["+strings.Join(many, ",")+"]"), nil, true); !strings.Contains(msg, "at most") {
		t.Fatalf("tenant save with %d names: %q", len(many), msg)
	}
}

func mustJSONArray(t *testing.T, s string) []any {
	t.Helper()
	var v []any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// T-1046 review (3): the field's and the Advanced config's names are looked
// up in one batch under one deadline, so two names that never answer cost
// one budget, not two.
func TestLocalAddrFieldAndAdvancedShareOneDeadline(t *testing.T) {
	f := newLAAdv(t)
	oldB := localAddrBudget
	t.Cleanup(func() { localAddrBudget = oldB })
	localAddrBudget = time.Second
	f.slow["slow-field.test"] = 4 * time.Second
	f.slow["slow-adv.test"] = 4 * time.Second
	a := f.host(f.admin, "sf.example.test", "slow-field.test", "")
	b := f.host(f.admin, "sa.example.test", "", laOverride(`"slow-adv.test"`))
	start := time.Now()
	out := f.build(a, b)
	took := time.Since(start)
	if strings.Contains(out, "slow-field.test") || strings.Contains(out, "slow-adv.test") {
		t.Fatalf("name past the deadline deployed: %s", out)
	}
	f.mu.Lock()
	skew := f.started["slow-adv.test"].Sub(f.started["slow-field.test"]).Abs()
	f.mu.Unlock()
	if skew > localAddrBudget/2 {
		t.Fatalf("lookups started %v apart: not one batch", skew)
	}
	if took < localAddrBudget || took > localAddrBudget*8/5 {
		t.Fatalf("build took %v, want about one budget (%v), not two", took, localAddrBudget)
	}
}

// T-1046 review round 2: a value Caddy refuses for its address family is
// left out at sync and refused at save, and a name under tcp4/ or tcp6/ is
// looked up for that family only, with its own memo entry.
func TestLocalAddrFamilyAtSyncAndSave(t *testing.T) {
	f := newLAAdv(t)
	f.resolve["dual.test"] = true      // any family
	f.resolve["tcp4/dual.test"] = true // an A record, no AAAA
	bad := f.host(f.tenant, "fam.example.test", "", laOverride(`"tcp6/192.0.2.1"`))
	field := f.host(f.admin, "field6.example.test", "tcp6/192.0.2.1", "")
	v4 := f.host(f.admin, "v4.example.test", "tcp4/dual.test", "")
	v6 := f.host(f.admin, "v6.example.test", "", laIntercept("tcp6/dual.test"))
	anyF := f.host(f.admin, "any.example.test", "dual.test", "")
	out := f.build(bad, field, v4, v6, anyF)
	if strings.Contains(out, "192.0.2.1") {
		t.Fatalf("tcp6/192.0.2.1 deployed: %s", out)
	}
	if !strings.Contains(out, `"local_address":"tcp4/dual.test"`) || !strings.Contains(out, `"local_address":"dual.test"`) {
		t.Fatalf("names that resolve for their family left out: %s", out)
	}
	if strings.Contains(out, "tcp6/dual.test") {
		t.Fatalf("tcp6/ name without an IPv6 address deployed: %s", out)
	}
	for _, k := range []string{"dual.test", "tcp4/dual.test", "tcp6/dual.test"} {
		if f.lookups(k) != 1 {
			t.Fatalf("%s looked up %d times, want 1 (one per name and family)", k, f.lookups(k))
		}
	}
	got := strings.Join(f.notes("local_address_skipped"), "\n")
	for _, want := range []string{
		`proxy host fam.example.test: deployed without local_address "tcp6/192.0.2.1" from its Advanced config, it is not an address Caddy accepts`,
		`proxy host v6.example.test: deployed without local_address "tcp6/dual.test" from its Advanced config, the host name does not resolve to an IPv6 address`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("notes:\n%s\nwant one with:\n%s", got, want)
		}
	}
	if msg := f.s.validateProxyAdvanced(f.s.Caddy, &bad); !strings.Contains(msg, `"tcp6/192.0.2.1" is not a value Caddy accepts`) {
		t.Fatalf("save of tcp6/192.0.2.1: %q", msg)
	}
	if msg := f.s.validateProxyAdvanced(f.s.Caddy, &v6); !strings.Contains(msg, `"tcp6/dual.test" is not a value Caddy accepts`) {
		t.Fatalf("save of a tcp6/ name with no IPv6 address: %q", msg)
	}
	ok4 := f.host(f.admin, "ok4.example.test", "", laIntercept("tcp4/dual.test"))
	if msg := f.s.validateProxyAdvanced(f.s.Caddy, &ok4); msg != "" {
		t.Fatalf("save of a tcp4/ name with an IPv4 address refused: %q", msg)
	}
}

// T-1046 review round 2: the save check looks an Advanced config's names
// up in parallel under ONE deadline, not one after another.
func TestAdvancedLocalAddrSaveLookupsShareOneDeadline(t *testing.T) {
	f := newLAAdv(t)
	oldB := localAddrBudget
	t.Cleanup(func() { localAddrBudget = oldB })
	localAddrBudget = time.Second
	handle := func(names ...string) string {
		var hs []string
		for _, n := range names {
			hs = append(hs, `{"handler":"intercept","handle_response":[{"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}],"transport":{"protocol":"http","local_address":"`+n+`"}}]}]}]}`)
		}
		return "[" + strings.Join(hs, ",") + "]"
	}
	// Four names that resolve, 400 ms each: together, not 1.6 s.
	var quick []string
	for i := 0; i < 4; i++ {
		n := fmt.Sprintf("q%d.src.test", i)
		f.resolve[n] = true
		f.slow[n] = 400 * time.Millisecond
		quick = append(quick, n)
	}
	p := f.host(f.admin, "quick.example.test", "", handle(quick...))
	start := time.Now()
	if msg := f.s.validateProxyAdvanced(f.s.Caddy, &p); msg != "" {
		t.Fatalf("refused: %q", msg)
	}
	if d := time.Since(start); d > 1200*time.Millisecond {
		t.Fatalf("four 400 ms lookups took %v: not in parallel", d)
	}
	// Three names that never answer in time: one budget, not three.
	var hang []string
	for i := 0; i < 3; i++ {
		n := fmt.Sprintf("h%d.src.test", i)
		f.slow[n] = 4 * time.Second
		hang = append(hang, n)
	}
	p = f.host(f.admin, "hang.example.test", "", handle(hang...))
	start = time.Now()
	msg := f.s.validateProxyAdvanced(f.s.Caddy, &p)
	d := time.Since(start)
	if !strings.Contains(msg, `"h0.src.test" is not a value Caddy accepts`) {
		t.Fatalf("names past the deadline: %q", msg)
	}
	if d < localAddrBudget || d > localAddrBudget*8/5 {
		t.Fatalf("save took %v, want about one budget (%v), not three", d, localAddrBudget)
	}
}
