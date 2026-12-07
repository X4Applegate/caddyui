package server

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1168: a proxy host save writes the row only while it is still the
// version the save read, so a concurrent edit is reported, never silently
// overwritten.

func rowVersionHost(t *testing.T, e *secEnv) *models.ProxyHost {
	t.Helper()
	id, err := models.CreateProxyHost(e.db, 1, e.ids["admin"], &models.ProxyHost{Domains: "rv.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := models.GetProxyHost(e.db, id)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestUpdateProxyHostRefusesAStaleRow(t *testing.T) {
	e := newSecEnv(t)
	h := rowVersionHost(t, e)
	a, _ := models.GetProxyHost(e.db, h.ID)
	b, _ := models.GetProxyHost(e.db, h.ID)

	a.Notes = "first"
	if err := models.UpdateProxyHost(e.db, a); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if a.RowVersion != h.RowVersion+1 {
		t.Fatalf("saved copy version %d, want %d", a.RowVersion, h.RowVersion+1)
	}
	b.Notes = "second"
	if err := models.UpdateProxyHost(e.db, b); !errors.Is(err, models.ErrProxyHostChanged) {
		t.Fatalf("stale save: err %v, want ErrProxyHostChanged", err)
	}
	if got, _ := models.GetProxyHost(e.db, h.ID); got.Notes != "first" {
		t.Fatalf("stored notes %q: the stale save overwrote the first", got.Notes)
	}
	// The saved copy carries the new version, so it can be saved again.
	a.Notes = "third"
	if err := models.UpdateProxyHost(e.db, a); err != nil {
		t.Fatalf("save after save: %v", err)
	}
	// A host that is gone is not reported as a conflict.
	gone := *a
	gone.ID = 999999
	if err := models.UpdateProxyHost(e.db, &gone); err == nil || errors.Is(err, models.ErrProxyHostChanged) {
		t.Fatalf("missing host: err %v, want a not-found error", err)
	}
}

func TestProxyHostNarrowEditsBumpTheVersion(t *testing.T) {
	e := newSecEnv(t)
	h := rowVersionHost(t, e)
	steps := []struct {
		name string
		run  func() error
	}{
		{"toggle", func() error { _, err := models.ToggleProxyHost(e.db, h.ID); return err }},
		{"owner", func() error { return models.SetProxyHostOwner(e.db, h.ID, e.ids["alice"]) }},
		{"blocklist", func() error { return models.UpdateProxyHostIPBlocklist(e.db, h.ID, "192.0.2.0/24") }},
	}
	for _, s := range steps {
		stale, _ := models.GetProxyHost(e.db, h.ID)
		if err := s.run(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if err := models.UpdateProxyHost(e.db, stale); !errors.Is(err, models.ErrProxyHostChanged) {
			t.Errorf("%s: a save read before it got %v, want ErrProxyHostChanged", s.name, err)
		}
	}
}

func TestProxyHostFormSaveRefusesAStaleForm(t *testing.T) {
	e := newSecEnv(t)
	h := rowVersionHost(t, e)
	form := func(notes string, version int64) url.Values {
		return url.Values{"domains": {h.Domains}, "forward_scheme": {"http"}, "forward_host": {"10.0.0.5"}, "forward_port": {"8080"},
			"enabled": {"on"}, "notes": {notes}, "row_version": {strconv.FormatInt(version, 10)}}
	}
	path := "/proxy-hosts/" + strconv.FormatInt(h.ID, 10)

	// The edit page carries the version the form was loaded from.
	page := e.do(t, "admin", http.MethodGet, path+"/edit", nil).Body.String()
	if !strings.Contains(page, `name="row_version" value="`+strconv.FormatInt(h.RowVersion, 10)+`"`) {
		t.Fatal("edit form has no row_version field")
	}
	if rec := e.do(t, "admin", http.MethodPost, path, form("from tab one", h.RowVersion)); rec.Code != http.StatusSeeOther {
		t.Fatalf("first save: %d %s", rec.Code, rec.Body.String())
	}
	rec := e.do(t, "admin", http.MethodPost, path, form("from tab two", h.RowVersion))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "changed by someone else") {
		t.Fatalf("stale form: %d, want 409 with the reload message", rec.Code)
	}
	if got, _ := models.GetProxyHost(e.db, h.ID); got.Notes != "from tab one" {
		t.Fatalf("stored notes %q: the stale form overwrote the first save", got.Notes)
	}
	// A form without the field (an older page) still saves.
	f := form("no field", 0)
	f.Del("row_version")
	if rec := e.do(t, "admin", http.MethodPost, path, f); rec.Code != http.StatusSeeOther {
		t.Fatalf("form without row_version: %d", rec.Code)
	}
}

func TestProxyHostAPIUpdateRowVersionAndBodyCap(t *testing.T) {
	e := newSecEnv(t)
	h := rowVersionHost(t, e)
	path := "/api/v1/proxy-hosts/" + strconv.FormatInt(h.ID, 10)

	if rec := e.apiJSON(t, "admin", http.MethodPut, path, map[string]any{"notes": "one", "row_version": h.RowVersion}); rec.Code != http.StatusOK {
		t.Fatalf("matching row_version: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.apiJSON(t, "admin", http.MethodPut, path, map[string]any{"notes": "two", "row_version": h.RowVersion}); rec.Code != http.StatusConflict {
		t.Fatalf("stale row_version: %d, want 409", rec.Code)
	}
	if got, _ := models.GetProxyHost(e.db, h.ID); got.Notes != "one" {
		t.Fatalf("stored notes %q after the refused update", got.Notes)
	}
	// Without row_version the update applies, as before.
	rec := e.apiJSON(t, "admin", http.MethodPut, path, map[string]any{"notes": "three"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"row_version":`) {
		t.Fatalf("update without row_version: %d %s", rec.Code, rec.Body.String())
	}
	// The update body is capped like create.
	if rec := e.apiJSON(t, "admin", http.MethodPut, path, map[string]any{"notes": strings.Repeat("x", apiProxyHostMaxBody)}); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized update body: %d, want 413", rec.Code)
	}
}
