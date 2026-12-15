// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"log"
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
// an external change), and the sync snapshots the live config as before.
// The sync takes one snapshot either way; the preview takes none.
//
// Out of scope: a save still replaces the routes CaddyUI does not manage.

// previewBeforeEntry is the live config a preview replaced, and what it
// loaded instead.
type previewBeforeEntry struct {
	cfg     map[string]any
	cfgJSON string
	// loaded is the canonical JSON of the config the preview loaded.
	loaded string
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
func (s *Server) recordPreviewBefore(serverID int64, current map[string]any, currentJSON string, loaded map[string]any) {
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
			s.previewBefore[serverID] = prev
			return
		}
	}
	cfg, err := deepCopyMap(current)
	if err != nil {
		delete(s.previewBefore, serverID)
		return
	}
	s.previewBefore[serverID] = previewBeforeEntry{cfg: cfg, cfgJSON: currentJSON, loaded: loadedKey}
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
