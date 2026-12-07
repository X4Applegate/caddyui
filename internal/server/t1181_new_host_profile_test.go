// SPDX-License-Identifier: Apache-2.0

package server

import (
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1181: a new host has no ID before it is saved, so its preview used to be
// built without the middleware profile the save attaches. Caddy here refuses
// the host only when its route carries the profile's header, so a refusal
// proves the profile reached the previewed config.
func TestNewHostPreviewIncludesProfile(t *testing.T) {
	a := newApplyEnv(t, func(body string) bool { return routeForHas(body, "new.example.test", "X-Profile") })
	pid := newTestProfile(t, a.s, "Hardened", "")
	p := &models.ProxyHost{Domains: "new.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true}

	if msg := a.s.previewProxyHostValidateProfile(a.serverID, p, pid); msg == "" {
		t.Fatal("new host previewed without its profile")
	}
	if p.ID != 0 {
		t.Fatalf("preview changed the caller's row ID to %d", p.ID)
	}
	if msg := a.s.previewProxyHostValidateProfile(a.serverID, p, 0); msg != "" {
		t.Fatalf("no profile chosen, but refused: %s", msg)
	}
	if msg := a.s.previewProxyHostValidate(a.serverID, p); msg != "" {
		t.Fatalf("stored attachment (none) refused: %s", msg)
	}
	// A stale attachment on the placeholder ID must not leak in.
	if models.ProxyHostProfileID(a.db, previewNewHostID) != 0 {
		t.Fatal("placeholder ID has a stored profile")
	}
}

// An edit previews the profile picked on the form, not the stored one.
func TestEditHostPreviewUsesFormProfile(t *testing.T) {
	a := newApplyEnv(t, func(body string) bool { return routeForHas(body, "one.example.test", "X-Profile") })
	pid := newTestProfile(t, a.s, "Hardened", "")
	id := a.host(t, "one.example.test")
	h, err := models.GetProxyHost(a.db, id)
	if err != nil || h == nil {
		t.Fatal(err)
	}
	if msg := a.s.previewProxyHostValidate(a.serverID, h); msg != "" {
		t.Fatalf("stored (none) refused: %s", msg)
	}
	if msg := a.s.previewProxyHostValidateProfile(a.serverID, h, pid); msg == "" {
		t.Fatal("edit previewed without the newly picked profile")
	}
	_ = models.SetProxyHostProfile(a.db, id, pid)
	if msg := a.s.previewProxyHostValidateProfile(a.serverID, h, 0); msg != "" {
		t.Fatalf("removing the profile still previewed with it: %s", msg)
	}
}
