// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestETagBulkDefaultsConflictStopsAllWrites(t *testing.T) {
	for _, tc := range []struct {
		name        string
		count       int
		refuseFirst bool
	}{
		{"single", 1, false}, {"batch", 2, false}, {"during bisection", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newApplyEnv(t, nil)
			var ids []int64
			for i := 0; i < tc.count; i++ {
				ids = append(ids, a.host(t, fmt.Sprintf("h%d.example.test", i)))
			}
			if err := saveProxyDefaults(a.db, map[string]any{"RobotsTxtDisallowAll": true}, "admin@t"); err != nil {
				t.Fatal(err)
			}
			store := &configStoreCaddy{}
			store.setLive(t, snap293Live)
			api := withTags(t, &snap293Fixture{s: a.s, sid: a.serverID, caddy: store})
			api.refuseFirst = tc.refuseFirst
			want := 1
			if tc.refuseFirst {
				want++
			}
			api.before = func(a *tagAdmin, r *http.Request) {
				if r.Method == http.MethodPost && len(a.writes) == want-1 {
					a.changeOutside()
					a.before = nil
				}
			}
			page := a.previewThenConfirm(t, context.Background(), ids)
			if !strings.Contains(page, "changed outside CaddyUI") {
				t.Error("missing conflict warning")
			}
			for _, id := range ids {
				h, err := models.GetProxyHost(a.db, id)
				if err != nil || h == nil || h.RobotsTxtDisallowAll {
					t.Errorf("host %d changed or unavailable: %v", id, err)
				}
			}
			api.mu.Lock()
			defer api.mu.Unlock()
			if len(api.writes) != want || store.liveJSON() != "{\"external\":true}" {
				t.Fatalf("unexpected writes or lost change: %v", api.writes)
			}
		})
	}
}
