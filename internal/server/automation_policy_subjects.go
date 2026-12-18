// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Ownership record for the internal-CA and Managed DNS DNS-01 automation
// policies CaddyUI writes (issue #307, PR #308), modelled on the
// certificate key type marker (cert_key_type.go).
//
// An imported Caddyfile's `tls internal` / `tls { dns … }` policy has
// exactly the shape CaddyUI generates, so shape alone cannot tell ours
// from an admin's. Instead CaddyUI remembers, per server and per policy
// kind, the subjects it put into those policies on the last successful
// full sync. A full sync then removes only recorded subjects the new set
// no longer has; everything else — imported, hand-written via the API,
// catch-all — is left alone. The Caddyfile-import push never adds to the
// record.
//
// The stored value is JSON: {"internal":[…],"dns01":[…]}. An absent
// setting means no full sync has recorded yet (fresh install or upgrade);
// a stored "{}" means a sync recorded an empty set. The distinction
// drives the one-time upgrade seeding below.
const settingAutomationPolicySubjectsWrittenPrefix = "automation_policy_subjects_written_"

// automationSubjects is the recorded set: policy kind -> subjects.
type automationSubjects map[string][]string

func automationPolicySubjectsWrittenKey(serverID int64) string {
	return settingAutomationPolicySubjectsWrittenPrefix + strconv.FormatInt(serverID, 10)
}

// automationPolicySubjectsWritten returns the recorded subjects and
// whether a record exists at all.
func (s *Server) automationPolicySubjectsWritten(serverID int64) (automationSubjects, bool) {
	if s == nil || s.DB == nil {
		return nil, false
	}
	raw := mustGetSetting(s.DB, automationPolicySubjectsWrittenKey(serverID))
	if raw == "" {
		return nil, false
	}
	out := automationSubjects{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, false
	}
	return out, true
}

// recordAutomationPolicySubjectsWritten stores the subjects of the
// internal/DNS-01 policies in incoming after Caddy accepted them.
func (s *Server) recordAutomationPolicySubjectsWritten(serverID int64, incoming []map[string]any) {
	if s == nil || s.DB == nil {
		return
	}
	raw, err := json.Marshal(subjectsOfAutomationPolicies(incoming))
	if err != nil {
		return
	}
	if string(raw) == mustGetSetting(s.DB, automationPolicySubjectsWrittenKey(serverID)) {
		return
	}
	_ = models.SetSetting(s.DB, automationPolicySubjectsWrittenKey(serverID), string(raw))
}

// subjectsOfAutomationPolicies collects the subjects of the internal-CA
// and DNS-01 policies in incoming, by kind, deduplicated and sorted.
func subjectsOfAutomationPolicies(incoming []map[string]any) automationSubjects {
	seen := map[string]map[string]bool{}
	for _, p := range incoming {
		kind := automationPolicyKind(p)
		if kind == "" {
			continue
		}
		subs, _ := p["subjects"].([]any)
		for _, sub := range subs {
			name, ok := sub.(string)
			if !ok || name == "" {
				continue
			}
			if seen[kind] == nil {
				seen[kind] = map[string]bool{}
			}
			seen[kind][name] = true
		}
	}
	out := automationSubjects{}
	for kind, names := range seen {
		for name := range names {
			out[kind] = append(out[kind], name)
		}
		sort.Strings(out[kind])
	}
	return out
}

// seedAutomationSubjects builds the initial record on the first full sync
// after upgrading, when nothing is recorded yet: the internal/DNS-01
// subjects in the live config that belong to a proxy host or redirection
// on this server. That cleans up a policy already stale from #307 (its
// domain moved off the internal-CA / Managed DNS host but is still a
// proxy/redirection domain). Advanced-route domains are excluded: they
// may come from a Caddyfile import.
func seedAutomationSubjects(existing []any, ownedDomains map[string]bool) automationSubjects {
	out := automationSubjects{}
	seen := map[string]map[string]bool{}
	for _, policy := range existing {
		m, ok := policy.(map[string]any)
		if !ok {
			continue
		}
		kind := automationPolicyKind(m)
		if kind == "" {
			continue
		}
		subs, _ := m["subjects"].([]any)
		for _, sub := range subs {
			name, ok := sub.(string)
			if !ok || !ownedDomains[strings.ToLower(name)] {
				continue
			}
			if seen[kind] == nil {
				seen[kind] = map[string]bool{}
			}
			if !seen[kind][name] {
				seen[kind][name] = true
				out[kind] = append(out[kind], name)
			}
		}
	}
	for kind := range out {
		sort.Strings(out[kind])
	}
	return out
}

// proxyRedirectionDomains is the lowercase domain set of a server's proxy
// hosts and redirections, for upgrade seeding.
func proxyRedirectionDomains(proxies []models.ProxyHost, redirs []models.RedirectionHost) map[string]bool {
	out := map[string]bool{}
	for _, p := range proxies {
		for _, d := range p.DomainList() {
			out[strings.ToLower(d)] = true
		}
	}
	for _, r := range redirs {
		for _, d := range r.DomainList() {
			out[strings.ToLower(d)] = true
		}
	}
	return out
}

// recordedAutomationSubjects resolves the record a full sync should
// reconcile against: the stored record, or — first sync after upgrading —
// a seed from the live policies in cfg. cfg is the proposed config before
// applyAutomationPolicies runs on it.
func (s *Server) recordedAutomationSubjects(serverID int64, cfg map[string]any, proxies []models.ProxyHost, redirs []models.RedirectionHost) automationSubjects {
	if recorded, ok := s.automationPolicySubjectsWritten(serverID); ok {
		return recorded
	}
	return seedAutomationSubjects(automationPoliciesOf(cfg), proxyRedirectionDomains(proxies, redirs))
}

// automationPoliciesOf extracts apps.tls.automation.policies from cfg.
func automationPoliciesOf(cfg map[string]any) []any {
	apps, _ := cfg["apps"].(map[string]any)
	tlsApp, _ := apps["tls"].(map[string]any)
	automation, _ := tlsApp["automation"].(map[string]any)
	policies, _ := automation["policies"].([]any)
	return policies
}

// hasSubjects reports whether any subject is recorded.
func (a automationSubjects) hasSubjects() bool {
	for _, subs := range a {
		if len(subs) > 0 {
			return true
		}
	}
	return false
}
