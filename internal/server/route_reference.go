// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Keep the last successful write and a single, dated report per server.
// A sync may have replaced the very routes the administrator needs to see.
type routeReference struct {
	Endpoint string
	Written  routeInventory
	Last     []routeChange `json:",omitempty"`
	SeenAt   time.Time
	Active   bool   `json:",omitempty"`
	Notified string `json:",omitempty"`
}

func routeReferenceKey(id int64) string {
	return fmt.Sprintf("route_reference_v1_%d", id)
}

func (s *Server) routeReference(id int64, endpoint string) (routeReference, error) {
	raw, err := models.GetSetting(s.DB, routeReferenceKey(id))
	if err != nil {
		return routeReference{}, err
	}
	return decodeRouteReference(raw, endpoint), nil
}

func decodeRouteReference(raw, endpoint string) routeReference {
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(caddy.EndpointKey(endpoint))))
	var ref routeReference
	if raw == "" || json.Unmarshal([]byte(raw), &ref) != nil || ref.Endpoint != key {
		// No trusted comparison on first use or after repointing the server.
		return routeReference{Endpoint: key}
	}
	return ref
}

type importRouteReport struct {
	Waiting  bool
	Live     []routeChange
	Previous []routeChange
	SeenAt   time.Time
}

// A pending preview is a real write, never an outside change. The caller
// holds syncMu only while checking local state, never during an API request.
func (s *Server) routesStillCurrent(id int64, prior string) bool {
	if s.routeRestores[id] > 0 {
		return false
	}
	s.previewBeforeMu.Lock()
	_, preview := s.previewBefore[id]
	s.previewBeforeMu.Unlock()
	if preview {
		return false
	}
	now, err := models.GetSetting(s.DB, routeReferenceKey(id))
	return err == nil && now == prior
}

// GET /import must never consume the pending preview or send notifications.
func (s *Server) importRouteReport(id int64, endpoint, prior string, cfg map[string]any) *importRouteReport {
	if !s.syncMu.TryLock() {
		return nil
	}
	stable := s.routesStillCurrent(id, prior)
	s.syncMu.Unlock()
	if !stable {
		return nil
	}
	ref := decodeRouteReference(prior, endpoint)
	if ref.Written == nil {
		return &importRouteReport{Waiting: true}
	}
	live, err := inventoryRoutes(cfg)
	if err != nil {
		return nil
	}
	return &importRouteReport{Live: routeDifferences(ref.Written, live), Previous: ref.Last, SeenAt: ref.SeenAt}
}

// Caddy can serve a restored config before /load returns. Exclude it from
// comparisons until we have the answer, without holding syncMu over HTTP.
func (s *Server) loadRestoredConfig(id int64, cl *caddy.Client, cfg map[string]any) error {
	s.syncMu.Lock()
	if s.routeRestores == nil {
		s.routeRestores = make(map[int64]int)
	}
	s.routeRestores[id]++
	s.syncMu.Unlock()

	err := cl.Load(cfg)
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	s.routeRestores[id]--
	if s.routeRestores[id] == 0 {
		delete(s.routeRestores, id)
	}
	if err == nil {
		s.recordRouteSync(id, cl.EndpointKey(), nil, cfg)
	}
	return err
}

// Called only after the final write passes post-apply checks. Use the same
// pre-preview config as the snapshot, never a rebuild from pending DB edits.
// Reporting is best effort and cannot turn an accepted sync into an error.
func (s *Server) recordRouteSync(id int64, endpoint string, before, written map[string]any) {
	if err := s.updateRouteReference(id, endpoint, before, written); err != nil {
		log.Printf("sync(server=%d): could not record the HTTP route comparison", id)
	}
}

func (s *Server) updateRouteReference(id int64, endpoint string, before, written map[string]any) error {
	ref, err := s.routeReference(id, endpoint)
	if err != nil {
		return err
	}
	next, err := inventoryRoutes(written)
	if err != nil {
		return err
	}
	notify := false
	if ref.Written != nil && before != nil {
		live, err := inventoryRoutes(before)
		if err != nil {
			return err
		}
		wasActive, last := ref.Active, ref.Notified
		notify = ref.observe(live)
		if !wasActive && last == ref.Notified && len(routeDifferences(ref.Written, next)) == 0 {
			return nil
		}
	} else {
		ref.Notified = ""
	}
	ref.Active = false
	ref.Written = next
	return s.saveRouteReference(id, ref, notify)
}

// A second edit to the same host is a different change, even when its
// display labels are identical. A poll and a sync can see the same edit.
func (ref *routeReference) observe(live routeInventory) bool {
	changes := routeDifferences(ref.Written, live)
	ref.Active = len(changes) != 0
	if !ref.Active {
		ref.Notified = ""
		return false
	}
	b, _ := json.Marshal(live) // only strings, slices and maps
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(b))
	if ref.Notified == fingerprint {
		return false
	}
	ref.Notified, ref.Last, ref.SeenAt = fingerprint, changes, time.Now().UTC()
	return true
}

// Observe the health poll's GET without sending another request. A poll
// racing a save must not overwrite a newer reference or report a preview.
func (s *Server) observePolledRoutes(id int64, endpoint, prior string, body []byte) {
	ref := decodeRouteReference(prior, endpoint)
	if ref.Written == nil {
		return
	}
	var cfg map[string]any
	if json.Unmarshal(body, &cfg) != nil || cfg == nil {
		return
	}
	live, err := inventoryRoutes(cfg)
	if err != nil {
		return
	}
	active, last := ref.Active, ref.Notified
	notify := ref.observe(live)
	if active == ref.Active && last == ref.Notified {
		return
	}
	if !s.syncMu.TryLock() {
		return
	}
	defer s.syncMu.Unlock()
	if !s.routesStillCurrent(id, prior) {
		return
	}
	if err := s.saveRouteReference(id, ref, notify); err != nil {
		log.Printf("health poll: server %d: could not record the HTTP route comparison", id)
	}
}

func (s *Server) saveRouteReference(id int64, ref routeReference, notify bool) error {
	raw, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	if err := models.SetSetting(s.DB, routeReferenceKey(id), string(raw)); err != nil {
		return err
	}
	if notify {
		sendNotification(s.DB, notifyEvent{
			Event: "external_routes_changed", Title: "HTTP routes changed outside CaddyUI",
			Message:  fmt.Sprintf("HTTP routes changed on server %d. Review the report on /import.", id),
			Severity: severityWarning, Time: ref.SeenAt, Fields: map[string]any{"server_id": id},
		})
	}
	return nil
}
