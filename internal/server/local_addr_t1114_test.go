package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1114 item 3: a JSON null local_address is unset for Caddy, so it is
// neither left out with a note nor a refusal, under any transport.
func TestRawRouteLocalAddrNullIsUnset(t *testing.T) {
	f := newLAAdv(t)
	h := f.raw(f.admin, "nullhttp", rawProxy("nh.example.test", `{"protocol":"http","local_address":null}`), nil)
	c := f.raw(f.admin, "nullfcgi", rawProxy("nf.example.test", `{"protocol":"fastcgi","root":"/srv","local_address":null}`), nil)
	out := f.buildRaw(nil, h, c)
	if !strings.Contains(out, `"nh.example.test"`) || !strings.Contains(out, `"nf.example.test"`) {
		t.Fatalf("routes lost: %s", out)
	}
	if got := f.notes("local_address_skipped"); len(got) != 0 {
		t.Fatalf("null noted as left out: %q", got)
	}
}

// T-1114 item 4: a non-admin's Advanced route held as a whole (here for
// its account's rate-limit budget) has its names neither looked up nor
// counted toward the owner's names, as a proxy host answering 503.
func TestTenantHeldRawRouteNamesNotLookedUp(t *testing.T) {
	f := newLAAdv(t)
	f.resolve["held.src.test"] = true
	rr := f.raw(f.tenant, "held", rawProxy("held.example.test", `{"protocol":"http","local_address":"held.src.test"}`), nil)
	g := f.s.newTenantGuard(true)
	g.rb = map[string]bool{models.FleetResourceRawRoute + ":" + strconv.FormatInt(rr.ID, 10): true}
	b, _ := json.Marshal(f.s.buildMergedRoutesG(g, nil, nil, []models.RawRoute{rr}))
	if strings.Contains(string(b), "held.example.test") {
		t.Fatalf("held route deployed: %s", b)
	}
	if f.lookups("held.src.test") != 0 {
		t.Fatal("held route's name looked up")
	}
	if n := g.localAddrs().perOwner[f.tenant.ID]; n != 0 {
		t.Fatalf("held route's name counted: %d", n)
	}
}

// #235 round-2 review: an admin's Advanced route that deploys no entry
// (here, invalid JSON) clears its earlier local-address state.
func TestAdminRawRouteNoEntriesClearsState(t *testing.T) {
	f := newLAAdv(t)
	rr := f.raw(f.admin, "gone", rawProxy("gone.example.test", `{"protocol":"http","local_address":"nx-gone.test"}`), nil)
	f.buildRaw(nil, rr)
	f.s.localAddrMu.Lock()
	_, had := f.s.localAddrRawDropped[rr.ID]
	f.s.localAddrMu.Unlock()
	if !had {
		t.Fatal("no state to clear")
	}
	broken := rr
	broken.JSONData = `[]`
	f.buildRaw(nil, broken)
	f.s.localAddrMu.Lock()
	_, kept := f.s.localAddrRawDropped[rr.ID]
	f.s.localAddrMu.Unlock()
	if kept || len(f.notes("local_address_restored")) != 0 {
		t.Fatalf("state kept or restored note: %q", f.notes("local_address_restored"))
	}
}
