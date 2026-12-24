// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strconv"
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1013: global "Certificate key type" for certificates Caddy obtains.
//
// Caddy's default key for ACME-issued leaf certificates is ECDSA P-256.
// Let's Encrypt recommends P-384 (2026-12-03). The setting is written as
// `key_type` on the TLS automation policies CaddyUI owns (Managed DNS
// DNS-01 policies) and on a catch-all policy, so HTTP-01/TLS-ALPN hosts
// get it too. Empty (the default) = "Caddy default": nothing is written and
// a config pushed by an older CaddyUI is unchanged on upgrade. The key type
// only affects certificates obtained or renewed after the change.
const settingCertificateKeyType = "certificate_key_type"

// settingCertificateKeyTypeUsed is "1" once a key type other than Caddy
// default has been saved. Until then a sync with no Managed DNS policies
// skips the automation step entirely (no extra admin API read), exactly as
// before T-1013; afterwards it also runs to remove the catch-all key type
// when the setting goes back to Caddy default.
const settingCertificateKeyTypeUsed = "certificate_key_type_used"

// certificateKeyTypes are the values Caddy's automation policy accepts for
// key_type (caddytls.AutomationPolicy.KeyType), in the order the select
// shows them. "" is Caddy's default.
var certificateKeyTypes = []struct {
	Value string
	Label string
}{
	{"", "Caddy default (ECDSA P-256)"},
	{"p384", "ECDSA P-384 (recommended)"},
	{"rsa2048", "RSA 2048"},
	{"rsa4096", "RSA 4096"},
	{"ed25519", "Ed25519"},
}

// normalizeCertificateKeyType returns v when it is a supported key type and
// "" (Caddy default) for anything else, so an unknown value can never reach
// Caddy's config.
func normalizeCertificateKeyType(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "p256" {
		return "" // identical to Caddy's default; store as default
	}
	for _, kt := range certificateKeyTypes {
		if kt.Value != "" && kt.Value == v {
			return v
		}
	}
	return ""
}

func (s *Server) certificateKeyType() string {
	if s == nil || s.DB == nil {
		return ""
	}
	raw, _ := models.GetSetting(s.DB, settingCertificateKeyType)
	return normalizeCertificateKeyType(raw)
}

// withACMEKeyType returns policies with keyType stamped onto every policy
// whose issuers are all ACME (the DNS-01 policies). Internal-CA policies are
// left alone: the setting is about publicly issued certificates. A no-op for
// "". T-1023: a stamped policy is a shallow copy, so the caller's maps are
// never changed (safe if the policies are ever cached or shared).
func withACMEKeyType(policies []map[string]any, keyType string) []map[string]any {
	if keyType == "" {
		return policies
	}
	out := make([]map[string]any, len(policies))
	for i, p := range policies {
		if !policyIsACMEOnly(p) {
			out[i] = p
			continue
		}
		cp := make(map[string]any, len(p)+1)
		for k, v := range p {
			cp[k] = v
		}
		cp["key_type"] = keyType
		out[i] = cp
	}
	return out
}

func policyIsACMEOnly(p map[string]any) bool {
	issuers, _ := p["issuers"].([]any)
	if len(issuers) == 0 {
		return false
	}
	for _, is := range issuers {
		m, _ := is.(map[string]any)
		if mod, _ := m["module"].(string); mod != "acme" && mod != "zerossl" {
			return false
		}
	}
	return true
}

// settingCertificateKeyTypeWrittenPrefix + server ID holds the key_type
// value CaddyUI last wrote on that server's catch-all policy (T-1023), ""
// when it wrote none. It is the ownership marker: CaddyUI only ever removes
// or replaces a catch-all key_type equal to it, so a key_type an admin set
// by hand is never touched.
const settingCertificateKeyTypeWrittenPrefix = "certificate_key_type_written_"

func certificateKeyTypeWrittenKey(serverID int64) string {
	return settingCertificateKeyTypeWrittenPrefix + strconv.FormatInt(serverID, 10)
}

func (s *Server) certificateKeyTypeWritten(serverID int64) string {
	if s == nil || s.DB == nil {
		return ""
	}
	return mustGetSetting(s.DB, certificateKeyTypeWrittenKey(serverID))
}

// recordCertificateKeyTypeWritten stores the marker after Caddy accepted the
// config. Only writes when the value changes.
func (s *Server) recordCertificateKeyTypeWritten(serverID int64, owned string) {
	if s == nil || s.DB == nil || owned == s.certificateKeyTypeWritten(serverID) {
		return
	}
	if owned == "" {
		_ = models.DeleteSetting(s.DB, certificateKeyTypeWrittenKey(serverID))
		return
	}
	_ = models.SetSetting(s.DB, certificateKeyTypeWrittenKey(serverID), owned)
}

// applyCatchAllKeyType reconciles keyType onto the automation catch-all
// policy (the one without subjects) so hosts that use Caddy's default
// HTTP-01/TLS-ALPN issuance get the key type too. owned is the key_type
// CaddyUI wrote there last time ("" = none); the return value is the new
// marker to store. Caddy allows only one catch-all policy.
//
// keyType set:
//   - no catch-all: append {"key_type": keyType} — with no issuers Caddy
//     fills in its default issuers, so only the key type changes;
//   - catch-all whose key_type is empty or owned: set it;
//   - catch-all with some other key_type: an admin set it; keep it.
//
// keyType "" : remove the catch-all key_type only when it equals owned (and
// drop the policy if key_type was all it held). A different value means an
// admin changed it; CaddyUI keeps it and gives up ownership.
//
// A catch-all with a non-ACME issuer (internal / local_certs) is left alone
// and the marker is kept, so a key_type CaddyUI wrote before an issuer
// change can still be cleaned up if the issuer changes back. Other fields
// an admin wrote are always kept.
func applyCatchAllKeyType(cfg map[string]any, keyType, owned string) string {
	apps, _ := cfg["apps"].(map[string]any)
	if apps == nil {
		if keyType == "" {
			return ""
		}
		apps = ensureMap(cfg, "apps")
	}
	tlsApp, _ := apps["tls"].(map[string]any)
	if tlsApp == nil {
		if keyType == "" {
			return ""
		}
		tlsApp = ensureMap(apps, "tls")
	}
	automation, _ := tlsApp["automation"].(map[string]any)
	if automation == nil {
		if keyType == "" {
			return ""
		}
		automation = ensureMap(tlsApp, "automation")
	}
	policies, _ := automation["policies"].([]any)
	catchAll := -1
	for i, p := range policies {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if subs, has := m["subjects"].([]any); !has || len(subs) == 0 {
			catchAll = i
			break
		}
	}
	if catchAll < 0 {
		if keyType == "" {
			return ""
		}
		automation["policies"] = append(policies, map[string]any{"key_type": keyType})
		return keyType
	}
	m := policies[catchAll].(map[string]any)
	if m["issuers"] != nil && !policyIsACMEOnly(m) {
		return owned
	}
	current, _ := m["key_type"].(string)
	if current != "" && current != owned {
		return "" // an admin's value: never ours to change or remove
	}
	if keyType != "" {
		m["key_type"] = keyType
		return keyType
	}
	if current == "" {
		return ""
	}
	if len(m) == 1 {
		automation["policies"] = append(policies[:catchAll:catchAll], policies[catchAll+1:]...)
		if len(automation["policies"].([]any)) == 0 {
			delete(automation, "policies")
		}
		return ""
	}
	delete(m, "key_type")
	return ""
}

// automationPushNeeded reports whether the sync must run the automation
// push: there are policies, a key type is set, or one was set before (so a
// catch-all key type may need removing), or recorded internal/DNS-01
// subjects may need clearing (#308).
func (s *Server) automationPushNeeded(policies int, keyType string, recorded automationSubjects) bool {
	return policies > 0 || keyType != "" || recorded.hasSubjects() || mustGetSetting(s.DB, settingCertificateKeyTypeUsed) == "1"
}
