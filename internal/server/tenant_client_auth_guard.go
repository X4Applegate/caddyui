// SPDX-License-Identifier: Apache-2.0

package server

import (
	"log"

	"github.com/X4Applegate/caddyui/internal/models"
)

// v2.78.2: client certificate authentication (mTLS) names its trusted CA
// certificates by path, and Caddy reads those files from its own filesystem
// when it loads the config (caddy.BuildTLSConnectionPolicies). Like the
// upstream TLS files (tenantTLSFileReason), they are an administrator's
// setting. A host owned by a non-admin account may carry CA files only when
// they are exactly the list an administrator approved for it
// (models.ProxyHost.ClientAuthCAFilesApproved): the list an administrator
// last saved on the host, or the one in the proxy host defaults.
//
// Save time: validateProxyUpstreamsForUser refuses any other list from a
// non-admin (tenantClientAuthCAProblem), on every path that creates or
// edits a proxy host. Sync and preview time: withoutUnapprovedClientAuthCA
// leaves such a host out, so a row stored before this check, or written by
// a path that skipped it, is not deployed. It is not deployed without its
// CA files either, which would serve a site meant for mTLS to anyone.

const tenantClientAuthCAReason = "client certificate CA files are read from the Caddy server and are admin-only"

// tenantStateClientAuthCA is the noteTenantRouteState state of a host held
// by withoutUnapprovedClientAuthCA.
const tenantStateClientAuthCA = "skipped: client certificate CA files"

// tenantClientAuthCAProblem is the save-time refusal for a non-admin's host
// whose CA files are not the approved list, or "".
func tenantClientAuthCAProblem(p *models.ProxyHost) string {
	if p == nil || p.ClientAuthCAFilesApprovedMatch() {
		return ""
	}
	if models.CanonicalClientAuthCAFiles(p.ClientAuthCAFilesApproved) == "" {
		// Nothing approved: a new host, or one saved by an earlier version
		// with a list no administrator approved.
		return "Not allowed for a non-admin account: " + tenantClientAuthCAReason + ". No administrator has approved trusted CA certificate files for this host: ask an administrator to set them, or turn client certificate authentication off."
	}
	return "Not allowed for a non-admin account: " + tenantClientAuthCAReason + ". Keep the trusted CA certificate files an administrator set for this host, or ask an administrator."
}

// defaultClientAuthCAFiles is the CA file list in the proxy host defaults
// (which only an administrator saves), or "".
func (s *Server) defaultClientAuthCAFiles() string {
	if s == nil || s.DB == nil {
		return ""
	}
	return loadProxyDefaults(s.DB).clientAuthCAFiles()
}

// clientAuthCAFiles is the CA file list of these defaults, canonical, or "".
func (d proxyDefaults) clientAuthCAFiles() string {
	v, _ := d.Values["ClientAuthCAFiles"].(string)
	return models.CanonicalClientAuthCAFiles(v)
}

// prepareClientAuthCAApproval sets p.ClientAuthCAFilesApproved for a save
// of p by cu; stored is the row as it was before the save (nil for a new
// host). Call it before validateProxyUpstreamsForUser and the preview, and
// recordClientAuthCAApproval after the save.
//
// An administrator's save approves the list it saves when the host is new,
// when the list differs from the stored one (the administrator typed it),
// or when approve is set: the administrator ticked "approve" on the form,
// or sent the list in a REST request. An administrator's save that leaves
// an unapproved stored list as it was (one a non-admin account saved with
// an earlier version) keeps it unapproved, so editing something else on
// such a host never approves files nobody looked at.
//
// Anyone else's save keeps the stored approval; a list equal to the one in
// the proxy host defaults counts as approved too, as an administrator
// chose it for new hosts.
func (s *Server) prepareClientAuthCAApproval(cu *models.User, p, stored *models.ProxyHost, approve bool) {
	if p == nil {
		return
	}
	if isAdminUser(cu) {
		files := models.CanonicalClientAuthCAFiles(p.ClientAuthCAFiles)
		if stored != nil && files == "" {
			// Turning client certificate authentication off keeps what was
			// approved, so the same list can be turned on again.
			p.ClientAuthCAFilesApproved = stored.ClientAuthCAFilesApproved
			return
		}
		if stored == nil || approve || files != models.CanonicalClientAuthCAFiles(stored.ClientAuthCAFiles) {
			p.ClientAuthCAFilesApproved = files
			return
		}
		p.ClientAuthCAFilesApproved = stored.ClientAuthCAFilesApproved
		return
	}
	p.ClientAuthCAFilesApproved = ""
	if stored != nil {
		p.ClientAuthCAFilesApproved = stored.ClientAuthCAFilesApproved
	}
	if p.ClientAuthCAFilesApprovedMatch() {
		return
	}
	if d := s.defaultClientAuthCAFiles(); d != "" && models.CanonicalClientAuthCAFiles(p.ClientAuthCAFiles) == d {
		p.ClientAuthCAFilesApproved = d
	}
}

// recordClientAuthCAApproval stores p.ClientAuthCAFilesApproved (set by
// prepareClientAuthCAApproval, or read from the row) on row id when it
// differs from storedApproved, the value the row held before the save.
func (s *Server) recordClientAuthCAApproval(id int64, p *models.ProxyHost, storedApproved string) error {
	if s == nil || s.DB == nil || p == nil || id == 0 {
		return nil
	}
	if models.CanonicalClientAuthCAFiles(p.ClientAuthCAFilesApproved) == models.CanonicalClientAuthCAFiles(storedApproved) {
		return nil
	}
	return models.SetProxyHostClientAuthCAApproved(s.DB, id, p.ClientAuthCAFilesApproved)
}

// withoutUnapprovedClientAuthCA is the sync and preview enforcement: the
// proxies without the enabled hosts owned by a non-admin account whose
// client certificate CA files are not the approved list. serverID is the
// server being synced, whose held hosts are noted once in the Activity Log
// (noteTenantRouteState); a preview passes 0 and notes nothing.
func (s *Server) withoutUnapprovedClientAuthCA(serverID int64, proxies []models.ProxyHost) []models.ProxyHost {
	var kept []models.ProxyHost
	for i, p := range proxies {
		// Caddy reads the files only while client certificate authentication
		// is on (caddy.BuildTLSConnectionPolicies).
		if !p.Enabled || !p.ClientAuthEnabled() || p.ClientAuthCAFilesApprovedMatch() || !s.isTenantOwner(p.OwnerID) {
			if kept != nil {
				kept = append(kept, p)
			}
			continue
		}
		if kept == nil {
			kept = make([]models.ProxyHost, 0, len(proxies))
			kept = append(kept, proxies[:i]...)
		}
		if serverID > 0 {
			log.Printf("caddy sync: server %d: proxy host %d not deployed: its client certificate CA files were not approved by an administrator", serverID, p.ID)
			s.noteTenantRouteState(tenantRowRef{models.FleetResourceProxy, p.ID, "proxy host " + p.Domains, p.OwnerID}, tenantStateClientAuthCA)
		}
	}
	if kept == nil {
		return proxies
	}
	return kept
}

// approveDefaultClientAuthCA marks p's CA files approved when they are the
// list in the proxy host defaults (defaults, canonical; "" for none).
func approveDefaultClientAuthCA(p *models.ProxyHost, defaults string) {
	if p != nil && defaults != "" && models.CanonicalClientAuthCAFiles(p.ClientAuthCAFiles) == defaults {
		p.ClientAuthCAFilesApproved = defaults
	}
}
