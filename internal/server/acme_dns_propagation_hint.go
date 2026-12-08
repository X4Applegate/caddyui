// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"

	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #278 question 3 (T-1228): when Caddy gives up waiting for the
// DNS-01 TXT record, certmagic's error reads "timed out waiting for record
// to fully propagate". The fix is almost always a longer propagation
// timeout (Settings → DNS, globally or on the provider's card), so wherever
// CaddyUI shows that error it adds a hint pointing there.
//
// The Settings link is for administrators only: Settings → DNS is behind
// requireAdmin. Other users see the hint text and the Setup guide link,
// which every signed-in user can open.

const dnsPropagationTimeoutText = "timed out waiting for record to fully propagate"

// isDNSPropagationTimeout reports whether a certificate lifecycle error is
// certmagic's DNS-01 propagation timeout.
func isDNSPropagationTimeout(errText string) bool {
	return strings.Contains(strings.ToLower(errText), dnsPropagationTimeoutText)
}

// dnsPropagationHint is what the templates and the managed-certificate
// status JSON need to render the hint.
type dnsPropagationHint struct {
	// ProviderID / ProviderName name the DNS provider that solved the
	// challenge, when CaddyUI knows it. Empty = unknown; the hint then
	// points at the global setting only.
	ProviderID   string `json:"provider_id,omitempty"`
	ProviderName string `json:"provider_name,omitempty"`
	// SettingsURL is set for administrators only.
	SettingsURL string `json:"settings_url,omitempty"`
	DocsURL     string `json:"docs_url"`
}

const (
	dnsPropagationGlobalSettingsURL = "/settings/dns#settings-acme-dns-propagation"
	dnsPropagationDocsURL           = "/docs#dns-01-propagation"
)

// dnsPropagationHintFor returns the hint for a lifecycle state, or nil when
// the state carries no propagation timeout. providerID is the DNS provider
// configured on the certificate or host (may be empty or unknown).
func dnsPropagationHintFor(state *models.CertificateLifecycleStatus, providerID string, isAdmin bool) *dnsPropagationHint {
	if state == nil || !isDNSPropagationTimeout(state.Error) {
		return nil
	}
	hint := &dnsPropagationHint{DocsURL: dnsPropagationDocsURL}
	if d, ok := dns.Lookup(providerID); ok {
		hint.ProviderID = d.ID
		hint.ProviderName = d.DisplayName
	}
	if isAdmin {
		hint.SettingsURL = dnsPropagationGlobalSettingsURL
		if hint.ProviderID != "" {
			hint.SettingsURL = "/settings/dns#settings-dns-provider-" + hint.ProviderID + "-propagation"
		}
	}
	return hint
}
