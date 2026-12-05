// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1095: leftovers of the account rate-limit budget (T-1088 round 3).

func budgetZone(name string, n int) string {
	return fmt.Sprintf(`"%s":{"key":"{http.vars.client_ip}","window":"1h","max_events":%d}`, name, n)
}

func budgetRaw(t *testing.T, e *secEnv, owner int64, label, zones string) int64 {
	t.Helper()
	id, err := models.CreateRawRoute(e.db, 1, owner, &models.RawRoute{Label: label, Enabled: true,
		JSONData: `{"match":[{"host":["` + label + `.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{` + zones + `}},{"handler":"static_response","body":"probe-` + label + `"}]}`})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// budgetHeld runs the budget for the server's rows and returns the keys it
// holds.
func budgetHeld(t *testing.T, e *secEnv) []string {
	t.Helper()
	proxies, _, raws, _, ok := e.s.serverResources(1)
	if !ok {
		t.Fatal("serverResources")
	}
	g := e.s.newTenantGuard(false)
	e.s.planTenantRateBudget(g, proxies, raws)
	var out []string
	for k := range g.rb {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Item 1: deleting an administrator's account gives its rows to the
// administrator who deletes it, so they are not read as a non-admin's
// (owner unknown) and held for the budget. A non-admin's rows keep their
// owner and stay under the non-admin rules.
func TestDeleteAdminGivesRowsToDeleter(t *testing.T) {
	e := newSecEnv(t)
	admin2, err := models.CreateUser(e.db, "admin2@t", "x", "admin2", models.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	var adm2Raws []int64
	for i := 1; i <= 12; i++ { // 120,000 together: over a non-admin's budget
		adm2Raws = append(adm2Raws, budgetRaw(t, e, admin2, fmt.Sprintf("adm2-%d.example", i), budgetZone(fmt.Sprintf("z%d", i), 10000)))
	}
	adm2Proxy, err := models.CreateProxyHost(e.db, 1, admin2, &models.ProxyHost{Domains: "adm2.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.9", ForwardPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	adm2Redir, err := models.CreateRedirectionHost(e.db, 1, admin2, &models.RedirectionHost{Domains: "adm2r.example.test", ForwardScheme: "https", ForwardDomain: "example.org", ForwardHTTPCode: 301, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	aliceRaw := budgetRaw(t, e, e.ids["alice"], "a.alice", budgetZone("z", 10))
	if held := budgetHeld(t, e); len(held) != 0 {
		t.Fatalf("precondition: rows held while admin2 exists: %v", held)
	}

	rec := e.do(t, "admin", http.MethodPost, "/users/"+strconv.FormatInt(admin2, 10)+"/delete", nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("delete admin2: status %d: %s", rec.Code, rec.Body.String())
	}
	if u, _ := models.GetUserByID(e.db, admin2); u != nil {
		t.Fatal("admin2 not deleted")
	}
	owner := func(tbl string, id int64) int64 {
		var o sql.NullInt64
		if err := e.db.QueryRow(`SELECT owner_id FROM `+tbl+` WHERE id=?`, id).Scan(&o); err != nil {
			t.Fatal(err)
		}
		return o.Int64
	}
	for _, id := range adm2Raws {
		if got := owner("raw_routes", id); got != e.ids["admin"] {
			t.Errorf("admin2's raw route %d: owner %d, want the deleting administrator %d", id, got, e.ids["admin"])
		}
	}
	if got := owner("proxy_hosts", adm2Proxy); got != e.ids["admin"] {
		t.Errorf("admin2's proxy host: owner %d", got)
	}
	if got := owner("redirection_hosts", adm2Redir); got != e.ids["admin"] {
		t.Errorf("admin2's redirect: owner %d", got)
	}
	if held := budgetHeld(t, e); len(held) != 0 {
		t.Errorf("rows held for the budget after admin2 was deleted: %v", held)
	}
	acts, _ := models.ListActivity(e.db, 1, 50)
	noted := false
	for _, a := range acts {
		if a.Action == "user_delete" && strings.Contains(a.Detail, "14 row(s)") {
			noted = true
		}
	}
	if !noted {
		t.Error("the Activity Log does not say the rows changed owner")
	}

	// A non-admin's rows keep their owner when the account is deleted.
	rec = e.do(t, "admin", http.MethodPost, "/users/"+strconv.FormatInt(e.ids["alice"], 10)+"/delete", nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("delete alice: status %d", rec.Code)
	}
	if got := owner("raw_routes", aliceRaw); got != e.ids["alice"] {
		t.Errorf("alice's raw route: owner %d, want %d (kept)", got, e.ids["alice"])
	}
	if !e.s.isTenantOwner(sql.NullInt64{Int64: e.ids["alice"], Valid: true}) {
		t.Error("a deleted non-admin's rows are no longer read as a non-admin's")
	}
}

// Item 1: when the users table cannot be read, no row is held for the
// budget (an administrator's row would be read as a non-admin's).
func TestBudgetHoldsNothingWithoutUsers(t *testing.T) {
	e := newSecEnv(t)
	for i := 1; i <= 12; i++ {
		budgetRaw(t, e, e.ids["admin"], fmt.Sprintf("adm-%d.example", i), budgetZone(fmt.Sprintf("z%d", i), 10000))
	}
	if held := budgetHeld(t, e); len(held) != 0 {
		t.Fatalf("precondition: the administrator's rows held: %v", held)
	}
	if _, err := e.db.Exec(`UPDATE users SET is_admin = 'x' WHERE id = ?`, e.ids["admin"]); err != nil {
		t.Fatal(err)
	}
	if e.s.newOwnerTenancy().usersKnown() {
		t.Fatal("precondition: the users table should be unreadable")
	}
	if held := budgetHeld(t, e); len(held) != 0 {
		t.Errorf("rows held with the users table unreadable: %v", held)
	}
}

// refRateBudgetHolds is planTenantRateBudget's hold loop as T-1088 round 3
// wrote it (a recount for each row looked at), the reference the running
// tallies must agree with.
func refRateBudgetHolds(rows []budgetRow, limit int) []int {
	out := make([]bool, len(rows))
	total := func() int {
		all := map[string]int{}
		for i, r := range rows {
			if !out[i] {
				for name, c := range r.costs {
					all[name] = max(all[name], c)
				}
			}
		}
		return zoneCostSum(all)
	}
	lowers := func(i int) bool {
		for name, c := range rows[i].costs {
			other := 0
			for j, r := range rows {
				if j != i && !out[j] {
					other = max(other, r.costs[name])
				}
			}
			if c > other {
				return true
			}
		}
		return false
	}
	var held []int
	for total() > limit {
		pick := -1
		for i := len(rows) - 1; i >= 0 && pick < 0; i-- {
			if !out[i] && lowers(i) {
				pick = i
			}
		}
		for i := len(rows) - 1; i >= 0 && pick < 0; i-- {
			if !out[i] {
				pick = i
			}
		}
		if pick < 0 {
			break
		}
		out[pick] = true
		held = append(held, pick)
	}
	return held
}

// Item 2: the running tallies hold exactly the rows the recount did.
func TestRateBudgetHoldsMatchRecount(t *testing.T) {
	rng := rand.New(rand.NewSource(1095))
	for c := 0; c < 3000; c++ {
		n := 1 + rng.Intn(25)
		names := 1 + rng.Intn(10)
		costs := []int{0, 1, 500, 1000, 5000, 9000, 10000}
		rows := make([]budgetRow, n)
		for i := range rows {
			rows[i] = budgetRow{id: int64(i + 1), costs: map[string]int{}}
			for z := rng.Intn(4); z >= 0; z-- {
				rows[i].costs[fmt.Sprintf("z%d", rng.Intn(names))] = costs[rng.Intn(len(costs))]
			}
		}
		limit := rng.Intn(40000)
		got, want := rateBudgetHolds(rows, limit), refRateBudgetHolds(rows, limit)
		if !slices.Equal(got, want) {
			t.Fatalf("case %d (limit %d): held %v, the recount holds %v; rows %+v", c, limit, got, want, rows)
		}
	}
}

// slowBudgetRows is the shape that made the recount slow: old rows with
// zones of their own over the budget, and many newer rows that share one
// zone at the same size, so each hold looks past all of them.
func slowBudgetRows(n int) []budgetRow {
	rows := make([]budgetRow, n)
	own := n / 10
	for i := range rows {
		rows[i] = budgetRow{id: int64(i + 1), costs: map[string]int{}}
		if i < own {
			rows[i].costs[fmt.Sprintf("own%d", i)] = 2000
		} else {
			rows[i].costs["shared"] = 100
			rows[i].costs["shared2"] = 100
		}
	}
	return rows
}

// Item 2: the hold loop's cost no longer grows with the cube of the rows.
// The recount took seconds on this shape (2.15 s for 1,000 rows in the
// sync, measured in the T-1088 round-3 check); the tallies take
// milliseconds.
func TestRateBudgetHoldsFast(t *testing.T) {
	rows := slowBudgetRows(1500)
	start := time.Now()
	held := rateBudgetHolds(rows, tenantRateLimitAccountEvents)
	took := time.Since(start)
	t.Logf("1,500 rows: %d held in %v", len(held), took)
	if len(held) == 0 {
		t.Fatal("precondition: nothing held")
	}
	if took > time.Second {
		t.Errorf("1,500 rows took %v, want well under a second", took)
	}
}

// Item 3: a preview sorts the row it checks as the newest. alice is at her
// budget; a preview of one more route holds that route, not her newest
// stored one, as the sync after the save does. An edited row keeps its
// place (its creation time), not the oldest.
func TestBudgetPreviewHoldsTheNewRow(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	var ids []int64
	for i := 1; i <= 10; i++ { // 100,000: at the budget
		ids = append(ids, budgetRaw(t, e, alice, fmt.Sprintf("r%d.alice", i), budgetZone(fmt.Sprintf("z%d", i), 10000)))
	}
	lastLoadBody := func() string {
		e.mu.Lock()
		defer e.mu.Unlock()
		for i := len(e.reqs) - 1; i >= 0; i-- {
			if strings.HasPrefix(e.reqs[i], "POST /load") {
				return e.reqs[i]
			}
		}
		return ""
	}
	nw := &models.RawRoute{Label: "new.alice", Enabled: true, OwnerID: sql.NullInt64{Int64: alice, Valid: true},
		JSONData: `{"match":[{"host":["new.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{` + budgetZone("znew", 10000) + `}},{"handler":"static_response","body":"probe-new.alice"}]}`}
	e.s.previewRawRouteValidate(1, nw)
	body := lastLoadBody()
	if body == "" {
		t.Fatal("the preview loaded nothing")
	}
	if strings.Contains(body, "probe-new.alice") {
		t.Error("the preview deployed the new route over alice's budget")
	}
	for i := 1; i <= 10; i++ {
		if !strings.Contains(body, fmt.Sprintf("probe-r%d.alice", i)) {
			t.Errorf("the preview held alice's stored route r%d instead of the new one", i)
		}
	}

	// An eleventh stored route: the sync holds it, the newest. A preview
	// of an edit of it (the form's row has no creation time) holds it too.
	r11 := budgetRaw(t, e, alice, "r11.alice", budgetZone("z11", 10000))
	edit, err := models.GetRawRoute(e.db, r11)
	if err != nil {
		t.Fatal(err)
	}
	edit.CreatedAt = time.Time{}
	edit.JSONData = strings.ReplaceAll(edit.JSONData, "probe-r11.alice", "probe-r11-edited.alice")
	e.s.previewRawRouteValidate(1, edit)
	body = lastLoadBody()
	if strings.Contains(body, "probe-r11-edited.alice") {
		t.Error("the preview of an edit of alice's newest route deployed it over her budget")
	}
	if !strings.Contains(body, "probe-r10.alice") {
		t.Error("the preview of an edit of alice's newest route held an older route instead")
	}
	_ = ids
}
