// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strconv"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func addTenantRaw(t *testing.T, e *secEnv, owner int64, js, listen string) int64 {
	t.Helper()
	id, err := models.CreateRawRoute(e.db, 1, owner, &models.RawRoute{Label: "r", JSONData: js, Enabled: true, Listen: listen})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func rawRouteFor(host, body string) string {
	return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"static_response","body":"` + body + `"}]}`
}

// T-1073 item 3: a non-admin's Advanced route gives way to another
// account's proxy host, redirect or older Advanced route only while that
// row is deployed. One held at sync (here: an administrator's row has one
// of its names, or its listen port is not allowed) keeps no name from it.
func TestT1073AdvancedRouteGivesWayOnlyToDeployedRows(t *testing.T) {
	e := newSecEnv(t)
	alice, bob := e.ids["alice"], e.ids["bob"]
	addProxy(t, e, 0, "taken.example", "10.0.0.91") // administrator's
	// alice's proxy host is held: the administrator has taken.example.
	aliceProxy := addProxy(t, e, alice, "taken.example,shared-p.example", "203.0.113.91")
	bobRawP := addTenantRaw(t, e, bob, rawRouteFor("shared-p.example", "bob-p"), "")
	// alice's redirect is held the same way.
	aliceRedir := addRedirect(t, e, alice, "taken.example,shared-r.example", "alice-r.example")
	bobRawR := addTenantRaw(t, e, bob, rawRouteFor("shared-r.example", "bob-r"), "")
	// alice's older Advanced route is held for its listen port (below 1024).
	aliceRaw := addTenantRaw(t, e, alice, rawRouteFor("shared-a.example", "alice-a"), `[":81"]`)
	bobRawA := addTenantRaw(t, e, bob, rawRouteFor("shared-a.example", "bob-a"), "")
	// Controls: deployed rows of alice keep their names.
	addProxy(t, e, alice, "kept-p.example", "203.0.113.92")
	bobHeldP := addTenantRaw(t, e, bob, rawRouteFor("kept-p.example", "bob-kp"), "")
	addTenantRaw(t, e, alice, rawRouteFor("kept-a.example", "alice-ka"), "")
	bobHeldA := addTenantRaw(t, e, bob, rawRouteFor("kept-a.example", "bob-ka"), "")

	key := func(kind string, id int64) string { return kind + ":" + strconv.FormatInt(id, 10) }
	got := keptAtSync(t, e)
	for _, k := range []string{key("proxy", aliceProxy), key("redirect", aliceRedir), key("raw", aliceRaw), key("raw", bobHeldP), key("raw", bobHeldA)} {
		if got[k] {
			t.Errorf("%s is deployed; it should be held", k)
		}
	}
	for _, k := range []string{key("raw", bobRawP), key("raw", bobRawR), key("raw", bobRawA)} {
		if !got[k] {
			t.Errorf("%s is held; the other account's row with its name is itself held, so nobody would serve it", k)
		}
	}
}
