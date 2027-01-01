// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #293: the automatic snapshot of a save missed changes made outside
// CaddyUI (routes added through the Caddy API).
//
// A save previews its change first, and the preview is a real /load (Caddy
// ignores validate_only, T-0965), so it replaces the live config before the
// save's own sync runs. The sync then fetched the live config and stored
// THAT as its "auto: before sync" snapshot. It was already the preview's
// config, so the external routes were gone from both the live config and the
// snapshot. A manual sync has no preview, which is why its snapshot was right.
//
// Now the preview records the live config it read just before its /load,
// per server. The next sync of that server uses it as "before": for the auto
// snapshot, and for the post-apply rollback. It is used only when the live
// config the sync finds is still exactly what the preview loaded. Anything
// else means the config changed since the preview (another sync, a restore,
// an external change), and a protected sync stops. Legacy syncs snapshot the live config.
// A successful sync takes one snapshot. The preview takes none.
//
// Out of scope: a save still replaces the routes CaddyUI does not manage.

// previewBeforeEntry is the live config a preview replaced, and what it
// loaded instead.
type previewBeforeEntry struct {
	cfg     map[string]any
	cfgJSON string
	// loaded is the canonical JSON of the config the preview loaded.
	loaded      string
	conditional bool
}

// canonicalConfigJSON is a config as JSON with sorted keys, so the config a
// preview sent and the one Caddy returns for it compare equal.
func canonicalConfigJSON(v any) (string, bool) {
	var b []byte
	switch t := v.(type) {
	case string:
		b = []byte(t)
	default:
		var err error
		if b, err = json.Marshal(t); err != nil {
			return "", false
		}
	}
	var decoded any
	if err := json.Unmarshal(b, &decoded); err != nil {
		return "", false
	}
	out, err := json.Marshal(decoded)
	if err != nil {
		return "", false
	}
	return string(out), true
}

// recordPreviewBefore notes that a preview for serverID read current
// (currentJSON as Caddy returned it) and then loaded loaded, which Caddy
// accepted. Call it after the /load succeeded, under syncMu.
//
// Several previews before one sync (a bulk action, or a retry) keep the
// first "before": while the live config is still what the last preview
// loaded, nothing but CaddyUI's previews changed it.
func (s *Server) recordPreviewBefore(serverID int64, current map[string]any, currentJSON string, loaded map[string]any, conditional bool) {
	loadedKey, ok := canonicalConfigJSON(loaded)
	if !ok {
		return
	}
	s.previewBeforeMu.Lock()
	defer s.previewBeforeMu.Unlock()
	if s.previewBefore == nil {
		s.previewBefore = map[int64]previewBeforeEntry{}
	}
	if prev, ok := s.previewBefore[serverID]; ok {
		if liveKey, ok := canonicalConfigJSON(currentJSON); ok && liveKey == prev.loaded {
			prev.loaded = loadedKey
			prev.conditional = conditional
			s.previewBefore[serverID] = prev
			return
		}
	}
	cfg, err := deepCopyMap(current)
	if err != nil {
		delete(s.previewBefore, serverID)
		return
	}
	s.previewBefore[serverID] = previewBeforeEntry{cfg: cfg, cfgJSON: currentJSON, loaded: loadedKey, conditional: conditional}
}

// previewBeforeFor returns the live config a preview replaced, when liveJSON
// (the config a sync of serverID just fetched) is still what that preview
// loaded. A stale entry is dropped. The entry stays until clearPreviewBefore,
// so a sync that is retried (a guarded-transport fallback) finds it again.
func (s *Server) previewBeforeFor(serverID int64, liveJSON string) (map[string]any, string, bool) {
	s.previewBeforeMu.Lock()
	defer s.previewBeforeMu.Unlock()
	e, ok := s.previewBefore[serverID]
	if !ok {
		return nil, "", false
	}
	liveKey, ok := canonicalConfigJSON(liveJSON)
	if !ok || liveKey != e.loaded {
		delete(s.previewBefore, serverID)
		log.Printf("caddy sync: server %d: live config changed since the save preview; snapshotting the live config", serverID)
		return nil, "", false
	}
	cfg, err := deepCopyMap(e.cfg)
	if err != nil {
		return nil, "", false
	}
	return cfg, e.cfgJSON, true
}

// clearPreviewBefore forgets the preview's "before" once a sync of serverID
// has loaded its config.
func (s *Server) clearPreviewBefore(serverID int64) {
	s.previewBeforeMu.Lock()
	defer s.previewBeforeMu.Unlock()
	delete(s.previewBefore, serverID)
}

// syncBefore is the config a sync snapshots and rolls back to: the config a
// save preview replaced when there is one (issue #293), else the live config
// the sync fetched.
func (s *Server) syncBefore(serverID int64, current map[string]any, currentJSON string) (map[string]any, string) {
	if cfg, cfgJSON, ok := s.previewBeforeFor(serverID, currentJSON); ok {
		return cfg, cfgJSON
	}
	return current, currentJSON
}

// A preview writes the whole configuration and changes its ETag. Before
// using a fresh ETag, check that it still describes our previous write.
// Both preview and sync call this under syncMu, once per target server.
func (s *Server) checkPreviewVersion(serverID int64, raw, tag string) error {
	s.previewBeforeMu.Lock()
	defer s.previewBeforeMu.Unlock()
	entry, ok := s.previewBefore[serverID]
	if !ok || !entry.conditional {
		return nil
	}
	if tag == "" {
		return caddy.ErrMissingConfigETag
	}
	if live, ok := canonicalConfigJSON(raw); !ok || live != entry.loaded {
		return caddy.ErrConfigChanged
	}
	return nil
}

// noETagLogged holds the endpoints whose missing ETag was logged, once each.
var noETagLogged sync.Map

// Preserve the legacy path for endpoints that never advertise an ETag.
// A rejected conditional request must never fall back to /load.
func (s *Server) applyConfigVersion(serverID int64, cl *caddy.Client, current, proposed map[string]any, tag string) error {
	var err error
	if tag == "" {
		if _, logged := noETagLogged.LoadOrStore(cl.EndpointKey(), true); !logged {
			log.Printf("caddy sync: %s returns no usable ETag for /config/, so changes made at the same time outside CaddyUI are not detected", redactAdminURL(cl.EndpointKey()))
		}
		err = cl.LoadConfig(proposed)
	} else {
		err = cl.ReplaceConfigIfMatch(proposed, tag)
	}
	if err == nil {
		// Even a preview or an isolation trial is live until another write
		// succeeds. The sync may fail or CaddyUI may restart in between.
		s.recordRouteWrite(serverID, cl.EndpointKey(), current, proposed)
	}
	return err
}

func configVersionError(err error) bool {
	return errors.Is(err, errConfigRead) || errors.Is(err, caddy.ErrConfigChanged) || errors.Is(err, caddy.ErrMissingConfigETag)
}

func configConflictReason(err error) error {
	if errors.Is(err, errConfigRead) {
		return errConfigRead
	}
	if errors.Is(err, caddy.ErrMissingConfigETag) {
		return caddy.ErrMissingConfigETag
	}
	return caddy.ErrConfigChanged
}

// Sync failures have a persistent banner. Unattended syncs also need to
// reach the administrator without sending any of the config or its ETag.
func (s *Server) notifyConfigConflict(serverID int64, err error) {
	message := fmt.Sprintf("Sync stopped on server %d. %s", serverID, configConflictReason(err))
	log.Print(message)
	_ = models.LogActivity(s.DB, serverID, "system", "sync_config_conflict", "", message, false)
	sendNotification(s.DB, notifyEvent{
		Event: "sync_config_conflict", Title: "Configuration sync stopped", Message: message,
		Severity: severityWarning, Time: time.Now(), Fields: map[string]any{"server_id": serverID},
	})
}

// A failed check can trigger a rollback or another isolation trial. Only
// use the new tag if the live config is still the one we expect.
func checkExpectedConfig(expected, live map[string]any, tag string) error {
	if expected == nil {
		return nil
	}
	if tag == "" {
		return caddy.ErrMissingConfigETag
	}
	want, ok := canonicalConfigJSON(expected)
	if got, valid := canonicalConfigJSON(live); !ok || !valid || want != got {
		return caddy.ErrConfigChanged
	}
	return nil
}

func (s *Server) restoreConfigVersion(serverID int64, cl *caddy.Client, previous, expected map[string]any) error {
	if expected == nil {
		return s.applyConfigVersion(serverID, cl, nil, previous, "")
	}
	live, _, tag, err := cl.FetchConfigVersion()
	if err != nil {
		return err
	}
	if err := checkExpectedConfig(expected, live, tag); err != nil {
		return err
	}
	return s.applyConfigVersion(serverID, cl, nil, previous, tag)
}

var errConfigRead = errors.New("CaddyUI could not read the live configuration. Check the server before trying again.")

// A successful preview already replaced the live config. If sync stops
// before taking its usual snapshot, keep the original for manual recovery.
// Never reload it here: another writer may have changed Caddy in the meantime.
func (s *Server) preserveFailedPreview(id int64) {
	s.previewBeforeMu.Lock()
	entry, ok := s.previewBefore[id]
	s.previewBeforeMu.Unlock()
	if !ok || !entry.conditional {
		return
	}
	if s.autoSnapshotsEnabled() && entry.cfgJSON != "" && entry.cfgJSON != "null" {
		if _, err := models.CreateSnapshot(s.DB, id, models.SnapshotSourceAuto, "auto: before interrupted save", entry.cfgJSON); err != nil {
			log.Printf("sync(server=%d): recovery snapshot failed: %v", id, err)
			_ = models.LogActivity(s.DB, id, "system", "sync_snapshot_failed", "", err.Error(), false)
		} else {
			_ = models.PruneAutoSnapshots(s.DB, id, 20)
		}
	}
	// Also when the snapshot failed: a kept entry would refuse every later
	// save and sync of this server.
	s.clearPreviewBefore(id)
}

// Keep offline editing available when no preview has been applied: the save
// goes on, and its sync reports that Caddy cannot be read. Once a protected
// preview is live, a failed read must stop the rest of the save.
func (s *Server) previewReadError(id int64) error {
	if !s.hasProtectedPreview(id) {
		return nil
	}
	return errConfigRead
}

func (s *Server) hasProtectedPreview(id int64) bool {
	s.previewBeforeMu.Lock()
	defer s.previewBeforeMu.Unlock()
	return s.previewBefore[id].conditional
}

func (s *Server) syncReadError(id int64, err error) error {
	if s.hasProtectedPreview(id) {
		return fmt.Errorf("%w: %w", errConfigRead, err)
	}
	return fmt.Errorf("fetch current config: %w", err)
}
