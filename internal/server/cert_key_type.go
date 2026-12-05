// SPDX-License-Identifier: Apache-2.0

package server

import (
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

// withACMEKeyType stamps keyType onto every policy whose issuers are all
// ACME (the DNS-01 policies). Internal-CA policies are left alone: the
// setting is about publicly issued certificates. A no-op for "".
func withACMEKeyType(policies []map[string]any, keyType string) []map[string]any {
	if keyType == "" {
		return policies
	}
	for _, p := range policies {
		if policyIsACMEOnly(p) {
			p["key_type"] = keyType
		}
	}
	return policies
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

// applyCatchAllKeyType sets keyType on the automation catch-all policy (the
// one without subjects) so hosts that use Caddy's default HTTP-01/TLS-ALPN
// issuance get the key type too. Caddy allows only one catch-all policy:
//   - keyType set, no catch-all: append {"key_type": keyType} — with no
//     issuers Caddy fills in its default issuers, exactly as for the implicit
//     default policy, so only the key type changes;
//   - keyType set, one catch-all: set its key_type, keep everything else;
//   - keyType "" : remove a catch-all that holds nothing but key_type (the
//     one this function added), otherwise remove a key_type value that is
//     one of ours from the catch-all. Leaves the config untouched if there
//     is no automation at all.
//
// A catch-all policy with on_demand or other fields an admin wrote is kept
// as is apart from key_type.
func applyCatchAllKeyType(cfg map[string]any, keyType string) {
	apps, _ := cfg["apps"].(map[string]any)
	if apps == nil {
		if keyType == "" {
			return
		}
		apps = ensureMap(cfg, "apps")
	}
	tlsApp, _ := apps["tls"].(map[string]any)
	if tlsApp == nil {
		if keyType == "" {
			return
		}
		tlsApp = ensureMap(apps, "tls")
	}
	automation, _ := tlsApp["automation"].(map[string]any)
	if automation == nil {
		if keyType == "" {
			return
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
	if catchAll >= 0 {
		// An admin's catch-all with a non-ACME issuer (internal / local_certs)
		// is not about publicly issued certificates: leave it alone.
		if m := policies[catchAll].(map[string]any); m["issuers"] != nil && !policyIsACMEOnly(m) {
			return
		}
	}
	if keyType != "" {
		if catchAll < 0 {
			automation["policies"] = append(policies, map[string]any{"key_type": keyType})
			return
		}
		policies[catchAll].(map[string]any)["key_type"] = keyType
		return
	}
	if catchAll < 0 {
		return
	}
	m := policies[catchAll].(map[string]any)
	kt, _ := m["key_type"].(string)
	if kt == "" || normalizeCertificateKeyType(kt) != kt {
		return // not a value CaddyUI writes; an admin set it, keep it
	}
	if len(m) == 1 {
		automation["policies"] = append(policies[:catchAll:catchAll], policies[catchAll+1:]...)
		if len(automation["policies"].([]any)) == 0 {
			delete(automation, "policies")
		}
		return
	}
	delete(m, "key_type")
}

// automationPushNeeded reports whether the sync must run the automation
// push: there are policies, a key type is set, or one was set before (so a
// catch-all key type may need removing).
func (s *Server) automationPushNeeded(policies int, keyType string) bool {
	return policies > 0 || keyType != "" || mustGetSetting(s.DB, settingCertificateKeyTypeUsed) == "1"
}
