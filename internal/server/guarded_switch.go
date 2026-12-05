// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Per-server "Use the guarded transport" switch (T-1011).
//
// Caddy runs with --resume, so its autosave.json is what it starts from. A
// stock Caddy refuses to start from one that names the caddyui_guarded
// transport ("unknown module"), so going back to a stock image used to take
// the host down. Turning this switch off for a server and syncing puts every
// route of that server back on the plain `http` transport and removes every
// reference to the module from its config (scrubGuardedTransport), so the
// next autosave.json loads on any Caddy. On by default; admin-only; each
// change is written to the Activity Log and followed by a sync.

const guardedOffKeyPrefix = "guarded_transport_off_server_"

// guardedRefusedHint is appended to a sync error when Caddy refused the
// guarded transport but CaddyUI could not confirm the module is gone (its
// probe got no answer, or said "present"). CaddyUI's own fixed sentence.
const guardedRefusedHint = "This Caddy refused the caddyui_guarded transport. If this host now runs a stock Caddy image, turn off \"Use the guarded transport\" for it on the Caddy servers page and sync."

func guardedOffKey(serverID int64) string {
	return guardedOffKeyPrefix + strconv.FormatInt(serverID, 10)
}

// guardedTransportDisabled reports whether an administrator turned the
// guarded transport off for serverID. Unknown server (0) or a settings read
// error: not disabled, i.e. the secure default.
func (s *Server) guardedTransportDisabled(serverID int64) bool {
	if s == nil || s.DB == nil || serverID <= 0 {
		return false
	}
	v, err := models.GetSetting(s.DB, guardedOffKey(serverID))
	return err == nil && strings.TrimSpace(v) == "1"
}

// scrubGuardedTransport removes every reference to the guarded transport from
// proposed, the whole config about to be loaded into serverID's Caddy, when
// the switch is off for that server or its Caddy is known to lack the module.
// Neither Caddy could load (or later resume) such a reference.
// also are further values written to Caddy after the /load (the route
// subtrees); they are usually the same maps as in proposed, but are scrubbed
// on their own so that never has to hold (T-1011 review round 1).
func (s *Server) scrubGuardedTransport(serverID int64, cl *caddy.Client, proposed map[string]any, also ...any) {
	off := s.guardedTransportDisabled(serverID)
	if !off && cl != nil {
		if present, known := guardedTransportCached(cl.EndpointKey()); known && !present {
			off = true
		}
	}
	if !off {
		return
	}
	for _, v := range also {
		switch t := v.(type) {
		case map[string]map[string]any: // buildRawListenServers
			for _, srv := range t {
				caddy.StripGuardedTransport(srv)
			}
		default:
			caddy.StripGuardedTransport(v)
		}
	}
	if n := caddy.StripGuardedTransport(proposed); n > 0 {
		log.Printf("sync(server=%d): guarded transport off: %d reverse_proxy transport(s) put back on plain http", serverID, n)
	}
}

// guardedStates is, per managed server, what the Caddy servers page shows
// about the switch: "on", "off" (turned off by an administrator), or
// "unavailable" (on, but this Caddy is known to lack the module).
func (s *Server) guardedStates(servers []models.CaddyServer) map[int64]string {
	out := map[int64]string{}
	for _, sr := range servers {
		if sr.Type != models.CaddyServerTypeManaged {
			continue
		}
		switch {
		case s.guardedTransportDisabled(sr.ID):
			out[sr.ID] = "off"
		default:
			if present, known := guardedTransportCached(caddy.EndpointKey(sr.AdminURL)); known && !present {
				out[sr.ID] = "unavailable"
			} else {
				out[sr.ID] = "on"
			}
		}
	}
	return out
}

// setGuardedTransportHandler is POST /servers/{id}/guarded-transport
// (admin-only route group), form field enabled=1|0. It stores the switch,
// logs it, and syncs the server so the change reaches Caddy (and its
// autosave.json) at once.
func (s *Server) setGuardedTransportHandler(w http.ResponseWriter, r *http.Request) {
	// T-1021 item 6: defence in depth; the route group is admin-only too.
	if !isAdminUser(s.currentUser(r)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	srv, err := models.GetCaddyServer(s.DB, id)
	if err != nil || srv == nil {
		http.Error(w, "unknown server", http.StatusNotFound)
		return
	}
	if srv.Type != models.CaddyServerTypeManaged {
		http.Error(w, "external servers are read-only", http.StatusBadRequest)
		return
	}
	_ = r.ParseForm()
	var enable bool
	switch r.FormValue("enabled") {
	case "1":
		enable = true
	case "0":
		enable = false
	default:
		http.Error(w, "enabled must be 1 or 0", http.StatusBadRequest)
		return
	}
	if enable {
		err = models.DeleteSetting(s.DB, guardedOffKey(id))
	} else {
		err = models.SetSetting(s.DB, guardedOffKey(id), "1")
	}
	if err != nil {
		http.Redirect(w, r, "/servers?error="+url.QueryEscape("Could not save the guarded transport setting: "+err.Error()), http.StatusSeeOther)
		return
	}
	action, detail := "guarded_transport_on", "Use the guarded transport: on — non-admin routes are put on caddyui_guarded when this Caddy has the module"
	if !enable {
		action, detail = "guarded_transport_off", "Use the guarded transport: off — every route uses the plain http transport and the config no longer references caddyui_guarded; non-admin upstreams are checked at save time only (DNS rebinding not guarded)"
	}
	_ = models.LogActivity(s.DB, id, s.currentUserEmail(r), action, srv.Name, detail, true)
	if syncErr := s.syncCaddy(id, false); syncErr != nil {
		msg := fmt.Sprintf("Saved for %s, but the sync failed: %s", srv.Name, syncErr.Error())
		http.Redirect(w, r, "/servers?error="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}
	msg := fmt.Sprintf("Guarded transport turned on for %s and synced.", srv.Name)
	if !enable {
		msg = fmt.Sprintf("Guarded transport turned off for %s and synced: its config no longer references caddyui_guarded, so it can be switched to a stock Caddy image.", srv.Name)
	}
	http.Redirect(w, r, "/servers?flash="+url.QueryEscape(msg), http.StatusSeeOther)
}
