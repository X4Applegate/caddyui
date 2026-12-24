// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// tagAdmin models the version of the entire /config/ resource. It can
// inject a concurrent change just before a read or a conditional write.
type tagAdmin struct {
	mu          sync.Mutex
	store       *configStoreCaddy
	name        string
	version     int
	failRead    bool
	omitTag     bool
	weaken      bool
	refuseFirst bool
	writes      []string
	before      func(*tagAdmin, *http.Request)
}

func (a *tagAdmin) tag() string {
	return fmt.Sprintf(`"/config/ %s-%d"`, a.name, a.version)
}

func (a *tagAdmin) changeOutside() {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	a.store.live = map[string]any{"external": true}
	a.version++
}

func (a *tagAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.URL.Path == "/adapt" {
		_, _ = w.Write([]byte("{\"result\":{}}"))
		return
	}
	if a.before != nil {
		a.before(a, r)
	}
	if r.Method == http.MethodGet {
		if a.failRead && r.URL.Path == "/config/" {
			http.Error(w, "unavailable", 503)
			return
		}
		if r.URL.Path == "/config/" && !a.omitTag {
			w.Header().Set("ETag", a.tag())
			if a.weaken {
				w.Header().Set("ETag", "W/"+a.tag())
			}
		}
	} else {
		a.writes = append(a.writes, r.Method+" "+r.URL.Path+" "+r.Header.Get("If-Match"))
		if r.Method == http.MethodPost && r.URL.Path == "/config/" {
			if r.Header.Get("If-Match") != a.tag() {
				http.Error(w, "stale", http.StatusPreconditionFailed)
				return
			}
			if a.refuseFirst && len(a.writes) == 1 {
				http.Error(w, `{"error":"loading new config: rejected row"}`, http.StatusInternalServerError)
				return
			}
			// Reuse the snapshot fixture's recording of full replacements.
			r.URL.Path = "/load"
		}
		a.version++
	}
	a.store.ServeHTTP(w, r)
}

func withTags(t *testing.T, f *snap293Fixture) *tagAdmin {
	t.Helper()
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	a := &tagAdmin{store: f.caddy, name: srv.Name}
	api := httptest.NewServer(a)
	t.Cleanup(api.Close)
	srv.AdminURL = api.URL
	if err := models.UpdateCaddyServer(f.s.DB, srv); err != nil {
		t.Fatal(err)
	}
	return a
}

func saveTaggedHost(t *testing.T, f *snap293Fixture, targets ...int64) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"domains": {"other.example.test"}, "forward_scheme": {"http"}, "forward_host": {"10.0.0.6"},
		"forward_port": {"8081"}, "enabled": {"on"}, "ssl_enabled": {"on"}}
	for _, id := range targets {
		form.Add("deploy_to", fmt.Sprint(id))
	}
	w := httptest.NewRecorder()
	f.s.createProxyHost(w, asUser(postForm(t, "/proxy-hosts", form), f.sid, f.admin, nil))
	return w
}

func TestETagPreviewConflictStopsSave(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	a.before = func(a *tagAdmin, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == "/config/" || r.URL.Path == "/load") {
			a.changeOutside()
			a.before = nil
		}
	}
	w := saveTaggedHost(t, f)
	if !strings.Contains(w.Body.String(), "changed outside CaddyUI") {
		t.Errorf("expected a conflict message on the form, status %d", w.Code)
	}
	hosts, err := models.ListProxyHosts(f.s.DB, f.sid, 0, true, nil)
	if err != nil || len(hosts) != 1 {
		t.Errorf("hosts after rejected preview = %d, err=%v", len(hosts), err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.writes) != 1 || a.store.liveJSON() != `{"external":true}` {
		t.Fatalf("external change lost or write retried: %v", a.writes)
	}
}

func TestETagSaveUsesNewVersionAfterPreview(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	w := saveTaggedHost(t, f)
	if w.Code != http.StatusSeeOther || f.s.syncErrorFor(f.sid) != nil {
		t.Fatalf("status = %d, sync error = %v", w.Code, f.s.syncErrorFor(f.sid))
	}
	f.assertSnapshotBeforeFirstLoad(t, 2, true)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.writes) != 2 || a.writes[0] != fmt.Sprintf("POST /config/ \"/config/ %s-0\"", a.name) ||
		a.writes[1] != fmt.Sprintf("POST /config/ \"/config/ %s-1\"", a.name) {
		t.Fatalf("want two conditional replacements and no subtree writes, got %v", a.writes)
	}
}

func TestETagConflictAfterPreview(t *testing.T) {
	for _, tc := range []struct {
		when   string
		writes int
	}{{http.MethodGet, 1}, {http.MethodPost, 2}} {
		t.Run(tc.when, func(t *testing.T) {
			f := newSnap293Fixture(t)
			a := withTags(t, f)
			a.before = func(a *tagAdmin, r *http.Request) {
				if a.version == 1 && r.Method == tc.when && r.URL.Path == "/config/" {
					a.changeOutside()
					a.before = nil
				}
			}
			secondary := &tagAdmin{store: &configStoreCaddy{}, name: "other"}
			secondary.store.setLive(t, snap293Live)
			api := httptest.NewServer(secondary)
			t.Cleanup(api.Close)
			id, err := models.CreateCaddyServer(f.s.DB, &models.CaddyServer{Name: "other", AdminURL: api.URL, Type: models.CaddyServerTypeManaged})
			if err != nil {
				t.Fatal(err)
			}
			w := saveTaggedHost(t, f, id)
			assertPreviewRecovery(t, f)
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "saved in CaddyUI") {
				t.Errorf("expected a warning about the saved row, got status %d", w.Code)
			}
			if hosts, err := models.ListProxyHosts(f.s.DB, f.sid, 0, true, nil); err != nil || len(hosts) != 2 {
				t.Errorf("local host state = %d, err=%v", len(hosts), err)
			}
			if hosts, err := models.ListProxyHosts(f.s.DB, id, 0, true, nil); err != nil || len(hosts) != 0 {
				t.Errorf("unexpected secondary deployment: %d hosts, err=%v", len(hosts), err)
			}
			if e := f.s.syncErrorFor(f.sid); e == nil || !strings.Contains(e.Error, "changed outside CaddyUI") {
				t.Errorf("no conflict in sync banner: %v", e)
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if len(a.writes) != tc.writes || a.store.liveJSON() != "{\"external\":true}" {
				t.Fatalf("external change lost or write retried: %v", a.writes)
			}
		})
	}
}

func TestETagMissingAfterPreviewStopsSync(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	a.before = func(a *tagAdmin, r *http.Request) {
		a.omitTag = a.version > 0
	}
	saveTaggedHost(t, f)
	if e := f.s.syncErrorFor(f.sid); e == nil || !strings.Contains(e.Error, caddy.ErrMissingConfigETag.Error()) {
		t.Errorf("no warning after losing the ETag: %v", e)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.writes) != 1 {
		t.Errorf("unexpected fallback: %v", a.writes)
	}
}

func TestETagLayer4Only(t *testing.T) {
	f := newSnap293FixtureOpts(t, false)
	a := withTags(t, f)
	if w := layer4Save(t, f); w.Code != http.StatusSeeOther || f.s.syncErrorFor(f.sid) != nil {
		t.Fatalf("status = %d, sync error = %v", w.Code, f.s.syncErrorFor(f.sid))
	}
	f.assertSnapshotBeforeFirstLoad(t, 2, false)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.writes) != 2 || !strings.Contains(a.writes[1], a.name+"-1") {
		t.Fatalf("unexpected writes for Layer 4: %v", a.writes)
	}
}

func TestETagPerServer(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	b := &tagAdmin{store: &configStoreCaddy{}, name: "secondary", version: 7}
	b.store.setLive(t, snap293Live)
	api := httptest.NewServer(b)
	t.Cleanup(api.Close)
	other, err := models.CreateCaddyServer(f.s.DB, &models.CaddyServer{Name: b.name, AdminURL: api.URL, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateProxyHost(f.s.DB, other, 0, &models.ProxyHost{Domains: "second.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.8", ForwardPort: 8080, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a.before = func(a *tagAdmin, r *http.Request) {
		if r.Method == http.MethodPost {
			a.changeOutside()
			a.before = nil
		}
	}
	if err := f.s.syncCaddy(f.sid, false); !errors.Is(err, caddy.ErrConfigChanged) {
		t.Fatalf("first server error = %v", err)
	}
	if err := f.s.syncCaddy(other, false); err != nil {
		t.Fatalf("second server: %v", err)
	}
	if f.s.syncErrorFor(other) != nil || f.s.syncErrorFor(f.sid) == nil {
		t.Fatal("conflict leaked across servers")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.writes) != 1 || !strings.Contains(b.writes[0], "secondary-7") {
		t.Fatalf("wrong ETag for second server: %v", b.writes)
	}
}

func TestETagBackgroundConflictStopsRetryAndNotifies(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	sink, received := webhookSink(t, http.StatusNoContent, "")
	setSettings(t, f.s, map[string]string{settingNotifyWebhookURL: sink.URL, settingNotifyNtfyURL: ""})
	t.Cleanup(f.s.stopGuardedRetries)
	f.s.noteGuardedSyncResult(f.sid, nil, []guardSkip{{Why: caddy.GuardSkipProbeUnknown}})
	a.before = func(a *tagAdmin, r *http.Request) {
		if r.Method == http.MethodPost {
			a.changeOutside()
			a.before = nil
		}
	}
	if err := f.s.syncCaddy(f.sid, false); !errors.Is(err, caddy.ErrConfigChanged) {
		t.Fatalf("sync returned %v", err)
	}
	retries := &f.s.guardedRetry
	retries.mu.Lock()
	pending := retries.by[f.sid] != nil
	retries.mu.Unlock()
	if pending {
		t.Fatal("a retry is still queued after a conflict")
	}
	var n int
	if err := f.s.DB.QueryRow("SELECT count(*) FROM activity_log WHERE server_id=? AND action='sync_config_conflict' AND success=0", f.sid).Scan(&n); err != nil || n != 1 {
		t.Fatalf("activity log entries = %d, err = %v", n, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(received()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := received()
	if len(got) != 1 {
		t.Fatalf("got %d notifications, want 1", len(got))
	}
	var payload map[string]any
	if err := json.Unmarshal(got[0].body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["event"] != "sync_config_conflict" || payload["server_id"] != float64(f.sid) || !strings.Contains(fmt.Sprint(payload["message"]), "changed outside CaddyUI") {
		t.Fatalf("unexpected payload: %v", payload)
	}
}

func TestETagRollback(t *testing.T) {
	for _, change := range []string{"none", http.MethodGet, http.MethodPost} {
		t.Run(change, func(t *testing.T) {
			f := newSnap293Fixture(t)
			a := withTags(t, f)
			unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
			t.Cleanup(unhealthy.Close)
			host := &models.ProxyHost{Domains: hostportOf(t, unhealthy.URL), ForwardScheme: "http", ForwardHost: "app", ForwardPort: 8080, Enabled: true,
				Expectations: "[{\"label\":\"home\",\"method\":\"GET\",\"scheme\":\"http\",\"path\":\"/\",\"expect_status\":200}]"}
			if _, err := models.CreateProxyHost(f.s.DB, f.sid, 0, host); err != nil {
				t.Fatal(err)
			}
			a.before = func(a *tagAdmin, r *http.Request) {
				if a.version == 1 && r.Method == change && r.URL.Path == "/config/" {
					a.changeOutside()
					a.before = nil
				}
			}
			err := f.s.syncCaddy(f.sid, false)
			hold := f.s.syncHoldFor(f.sid)
			if err == nil || hold == nil {
				t.Fatalf("want failed check and hold, got %v, %v", err, hold)
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if change == "none" {
				if !hold.RolledBack || len(a.writes) != 2 || !strings.Contains(a.writes[1], a.name+"-1") || !strings.Contains(a.store.liveJSON(), externalRouteHost) {
					t.Fatalf("previous config not restored using If-Match: %v", a.writes)
				}
			} else if hold.RolledBack || !errors.Is(err, caddy.ErrConfigChanged) || a.store.liveJSON() != "{\"external\":true}" {
				t.Fatalf("rollback crossed an external change: %v, %v", err, a.writes)
			}
		})
	}
}

func TestETagConflictsDuringIsolation(t *testing.T) {
	for _, tc := range []struct {
		when       string
		after      int
		wantWrites int
	}{{http.MethodPost, 0, 2}, {http.MethodGet, 1, 2}, {http.MethodPost, 1, 3}, {http.MethodPost, 2, 4}} {
		t.Run(fmt.Sprintf("%s-after-%d", tc.when, tc.after), func(t *testing.T) {
			f := newGuardedFixture(t, true)
			addHost(t, f, f.adminID, "admin.example.test")
			addHost(t, f, f.tenantID, "tenant.example.test")
			store := &configStoreCaddy{}
			store.setLive(t, snap293Live)
			a := withTags(t, &snap293Fixture{s: f.s, sid: f.sid, caddy: store})
			a.refuseFirst = true
			a.before = func(a *tagAdmin, r *http.Request) {
				if len(a.writes) > 0 && a.version == tc.after && r.Method == tc.when && r.URL.Path == "/config/" {
					a.changeOutside()
					a.before = nil
				}
			}
			err := f.s.syncCaddy(f.sid, false)
			a.mu.Lock()
			defer a.mu.Unlock()
			if !errors.Is(err, caddy.ErrConfigChanged) || len(a.writes) != tc.wantWrites || a.store.liveJSON() != "{\"external\":true}" {
				t.Fatalf("expected a conflict with no unguarded restore: %v, writes: %v", err, a.writes)
			}
		})
	}
}

func assertPreviewRecovery(t *testing.T, f *snap293Fixture) {
	t.Helper()
	snaps := f.autoSnapshots(t)
	if len(snaps) != 1 || !strings.Contains(snaps[0].ConfigJSON, externalRouteHost) {
		t.Fatalf("expected one snapshot with the original external route, got %d snapshots", len(snaps))
	}
}

func TestETagReadFailure(t *testing.T) {
	for _, step := range []int{0, 1} {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			f := newSnap293Fixture(t)
			a := withTags(t, f)
			a.before = func(a *tagAdmin, r *http.Request) { a.failRead = a.version == step }
			w := saveTaggedHost(t, f)
			// Nothing applied yet: the save goes on as offline editing, and
			// the sync's banner reports the error.
			if stopped := strings.Contains(w.Body.String(), "could not read"); stopped != (step == 1) {
				t.Errorf("stopped = %v: status %d", stopped, w.Code)
			}
			hosts, err := models.ListProxyHosts(f.s.DB, f.sid, 0, true, nil)
			if err != nil || len(hosts) != 2 {
				t.Errorf("unexpected DB state: %d hosts, %v", len(hosts), err)
			}
			if step == 1 {
				assertPreviewRecovery(t, f)
			} else if len(f.autoSnapshots(t)) != 0 {
				t.Error("snapshot without preview")
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if len(a.writes) != step {
				t.Fatalf("writes: %v", a.writes)
			}
		})
	}
}

func TestETagConflictSnapshotsDisabled(t *testing.T) {
	f := newSnap293Fixture(t)
	if err := models.SetSetting(f.s.DB, settingAutoSnapshots, "0"); err != nil {
		t.Fatal(err)
	}
	a := withTags(t, f)
	a.before = func(a *tagAdmin, r *http.Request) {
		if a.version == 1 {
			a.changeOutside()
			a.before = nil
		}
	}
	if w := saveTaggedHost(t, f); w.Code != http.StatusConflict || len(f.autoSnapshots(t)) != 0 {
		t.Fatal("expected conflict without snapshot")
	}
}

func TestETagCertificateConflictStopsSave(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	a.before = func(a *tagAdmin, r *http.Request) {
		if a.version == 1 && r.Method == http.MethodPost {
			a.changeOutside()
			a.before = nil
		}
	}
	w := httptest.NewRecorder()
	form := url.Values{"name": {"test"}, "domains": {"example.test"}, "source": {models.CertSourcePath}, "cert_path": {"/certs/demo.crt"}, "key_path": {"/certs/demo.key"}}
	f.s.createCertificate(w, asUser(postForm(t, "/certificates", form), f.sid, f.admin, nil))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected a conflict, got %d", w.Code)
	}
	assertPreviewRecovery(t, f)
}

// External servers are read-only: a save writes nothing to their Caddy, and
// their own changes never stop a later save.
func TestETagExternalServerIsNeverWritten(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	srv.Type = models.CaddyServerTypeExternal
	if err := models.UpdateCaddyServer(f.s.DB, srv); err != nil {
		t.Fatal(err)
	}
	if w := saveTaggedHost(t, f); w.Code != http.StatusSeeOther {
		t.Fatalf("first save: %d", w.Code)
	}
	a.mu.Lock()
	a.changeOutside()
	a.mu.Unlock()
	hosts, err := models.ListProxyHosts(f.s.DB, f.sid, 0, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if msg := f.s.validateProposedConfig(f.sid, hosts, nil, nil, nil); msg != "" {
		t.Errorf("later save refused: %s", msg)
	}
	if msg := f.s.previewLayer4Validate(f.sid, &models.Layer4Proxy{Name: "l4", Protocol: "tcp", ListenPort: 5432, UpstreamHost: "10.0.0.9", UpstreamPort: 5432, Enabled: true}); msg != "" {
		t.Errorf("layer4 save refused: %s", msg)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.writes) != 0 {
		t.Errorf("wrote to a read-only server: %v", a.writes)
	}
}

// When the recovery snapshot cannot be stored, one conflict must not refuse
// every later sync.
func TestETagConflictWithFailingSnapshotRecovers(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	a.before = func(a *tagAdmin, r *http.Request) {
		if a.version == 1 && r.Method == http.MethodGet && r.URL.Path == "/config/" {
			a.changeOutside()
			a.before = nil
		}
	}
	if _, err := f.s.DB.Exec(`ALTER TABLE config_snapshots RENAME TO config_snapshots_gone`); err != nil {
		t.Fatal(err)
	}
	if w := saveTaggedHost(t, f); w.Code != http.StatusConflict {
		t.Fatalf("setup: save = %d, want a conflict", w.Code)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Errorf("the next sync still fails: %v", err)
	}
}

// A proxy that weakens the ETag: saves work, on the unprotected path.
func TestETagWeakenedByProxyStillSaves(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	a.weaken = true
	if w := saveTaggedHost(t, f); w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", w.Code, excerpt(w.Body.String(), "rror"))
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Errorf("sync: %v", err)
	}
}
