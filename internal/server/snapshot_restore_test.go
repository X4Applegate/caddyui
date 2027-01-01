// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
	"github.com/go-chi/chi/v5"
)

func TestRestoreSnapshotPreservesPreviousConfig(t *testing.T) {
	for _, tc := range []struct {
		name                                           string
		fetchFails, saveFails, loadFails, autoDisabled bool
		wantStatus, wantLoads                          int
		wantAction, wantDetail                         string
	}{
		{name: "success", wantStatus: http.StatusSeeOther, wantLoads: 1, wantAction: "snapshot_restored"},
		{name: "fetch failure", fetchFails: true, wantStatus: http.StatusBadGateway,
			wantAction: "snapshot_restore_failed", wantDetail: "cannot capture current Caddy config"},
		{name: "snapshot write failure", saveFails: true, wantStatus: http.StatusInternalServerError,
			wantAction: "snapshot_restore_failed", wantDetail: "test write failure"},
		{name: "Caddy rejects config", loadFails: true, wantStatus: http.StatusBadGateway, wantLoads: 1,
			wantAction: "snapshot_restore_failed", wantDetail: "invalid config"},
		{name: "automatic snapshots disabled", autoDisabled: true, wantStatus: http.StatusSeeOther, wantLoads: 1,
			wantAction: "snapshot_restored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newCSRFTestServer(t)
			const previous = `{"apps":{"http":{"servers":{}}}}`
			const target = `{"apps":{}}`
			live := previous
			loads := 0
			admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/config/":
					if tc.fetchFails {
						http.Error(w, "unavailable", 503)
						return
					}
					_, _ = io.WriteString(w, live)
				case r.Method == http.MethodPost && r.URL.Path == "/load":
					loads++
					if r.URL.RawQuery != "" {
						t.Errorf("unexpected load query: %s", r.URL.RawQuery)
					}
					if !tc.autoDisabled {
						snaps, err := models.ListSnapshots(s.DB, 1, 100)
						if err != nil || len(snaps) != 2 || snaps[0].ConfigJSON != previous {
							t.Errorf("previous configuration must be saved BEFORE load: snapshots=%v err=%v", snaps, err)
						}
					}
					if tc.loadFails {
						http.Error(w, "invalid config", 400)
						return
					}
					body, _ := io.ReadAll(r.Body)
					live = string(body)
				default:
					t.Errorf("unexpected admin request: %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			defer admin.Close()
			s.Caddy = caddy.New(admin.URL, "", "")
			id, err := models.CreateSnapshot(s.DB, 1, models.SnapshotSourceManual, "restore target", target)
			if err != nil {
				t.Fatal(err)
			}
			if tc.autoDisabled {
				if err := models.SetSetting(s.DB, settingAutoSnapshots, "0"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.saveFails {
				_, err := s.DB.Exec(`CREATE TRIGGER fail_snapshot_insert BEFORE INSERT ON config_snapshots BEGIN SELECT RAISE(FAIL, 'test write failure'); END`)
				if err != nil {
					t.Fatal(err)
				}
			}
			r := httptest.NewRequest(http.MethodPost, "/snapshots/"+strconv.FormatInt(id, 10)+"/restore", nil)
			routeCtx := chi.NewRouteContext()
			routeCtx.URLParams.Add("id", strconv.FormatInt(id, 10))
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeCtx))
			w := httptest.NewRecorder()
			s.restoreSnapshot(w, r)
			if w.Code != tc.wantStatus {
				t.Fatalf("status=%d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if loads != tc.wantLoads {
				t.Errorf("loads=%d, want %d", loads, tc.wantLoads)
			}
			wantLive := previous
			if tc.wantStatus == http.StatusSeeOther {
				wantLive = target
			}
			var got, want any
			if err := json.Unmarshal([]byte(live), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(wantLive), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("live=%s, want %s", live, wantLive)
			}
			acts, err := models.ListActivity(s.DB, 1, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(acts) != 1 {
				t.Fatalf("activity rows=%d, want 1: %+v", len(acts), acts)
			}
			a := acts[0]
			wantSuccess := tc.wantAction == "snapshot_restored"
			ref, err := s.routeReference(s.currentServerID(r), admin.URL)
			if err != nil || (ref.Written != nil) != wantSuccess || len(ref.Last) != 0 {
				t.Fatalf("only a successful restore should reset the route reference: %+v, %v", ref, err)
			}
			if a.Action != tc.wantAction || a.Success != wantSuccess || a.Target != "snapshot:"+strconv.FormatInt(id, 10) {
				t.Errorf("activity=%+v, want action=%s success=%v", a, tc.wantAction, wantSuccess)
			}
			if !strings.Contains(a.Detail, tc.wantDetail) {
				t.Errorf("activity detail=%q, want it to contain %q", a.Detail, tc.wantDetail)
			}
		})
	}
}

// A GET can see the restored routes before /load has answered. Only that
// server's comparison should be suspended during this interval.
func TestExternalRouteRestoreDuringPoll(t *testing.T) {
	f := newSnap293Fixture(t)
	f.s.healthFailures = map[int64]int{}
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, snap293Live)
	}))
	defer peer.Close()
	peerID, err := models.CreateCaddyServer(f.s.DB, &models.CaddyServer{Name: "peer", AdminURL: peer.URL, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	other, err := models.GetCaddyServer(f.s.DB, peerID)
	if err != nil {
		t.Fatal(err)
	}
	f.s.recordRouteWrite(peerID, peer.URL, nil, map[string]any{})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, snap293Live)
			return
		}
		f.s.pollOneServer(r.Context(), *srv)
		f.s.pollOneServer(r.Context(), *other)
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()
	srv.AdminURL = api.URL
	if err := models.UpdateCaddyServer(f.s.DB, srv); err != nil {
		t.Fatal(err)
	}
	f.s.recordRouteWrite(f.sid, api.URL, nil, map[string]any{})
	if err := models.SetSetting(f.s.DB, settingAutoSnapshots, "0"); err != nil {
		t.Fatal(err)
	}
	id, err := models.CreateSnapshot(f.s.DB, f.sid, models.SnapshotSourceManual, "restore", snap293Live)
	if err != nil {
		t.Fatal(err)
	}
	sid := strconv.FormatInt(id, 10)
	r := asUser(httptest.NewRequest(http.MethodPost, "/snapshots/"+sid+"/restore", nil), f.sid, f.admin, nil)
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", sid)
	w := httptest.NewRecorder()
	f.s.restoreSnapshot(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc)))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("restore failed: %d", w.Code)
	}
	f.s.pollOneServer(t.Context(), *srv)
	if ref := readRouteRef(t, f); len(ref.Last) > 0 || ref.Active || len(ref.Written["srv0"]) != 1 {
		t.Fatal("restore was reported as an outside change")
	}
	if ref, err := f.s.routeReference(other.ID, peer.URL); err != nil || !ref.Active || len(ref.Last) != 1 {
		t.Fatal("the other server's change was missed")
	}
}
