// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"log"
	"slices"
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
// record. Nor does it need to take subjects out of it: the import runs a full
// sync first, which already dropped the subjects of a host that is gone.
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
// whether a record exists at all. A record that cannot be read counts as an
// empty one: the sync then removes nothing. Reported as absent, it would be
// seeded again and could take a policy imported since.
func (s *Server) automationPolicySubjectsWritten(serverID int64) (automationSubjects, bool) {
	if s == nil || s.DB == nil {
		return nil, false
	}
	raw, err := models.GetSetting(s.DB, automationPolicySubjectsWrittenKey(serverID))
	if err == nil && raw == "" {
		return nil, false
	}
	out := automationSubjects{}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &out)
	}
	if err != nil || out == nil {
		log.Printf("caddy sync: server %d: the record of certificate policy domains is unreadable (%v); removing no policy this time", serverID, err)
		return automationSubjects{}, true
	}
	return out, true
}

// recordAutomationPolicySubjectsWritten stores the subjects of the
// internal/DNS-01 policies in incoming after Caddy accepted them, together
// with the subjects in keep.
//
// Until a sync has fully succeeded, keep is the old record: a rollback puts
// the old policies back, and they must still be known as CaddyUI's.
func (s *Server) recordAutomationPolicySubjectsWritten(serverID int64, incoming []map[string]any, keep ...automationSubjects) {
	if s == nil || s.DB == nil {
		return
	}
	record := subjectsOfAutomationPolicies(incoming)
	for _, k := range keep {
		for kind, names := range k {
			record[kind] = slices.Compact(slices.Sorted(slices.Values(slices.Concat(record[kind], names))))
		}
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return
	}
	if string(raw) == mustGetSetting(s.DB, automationPolicySubjectsWrittenKey(serverID)) {
		return
	}
	_ = models.SetSetting(s.DB, automationPolicySubjectsWrittenKey(serverID), string(raw))
}

// holdDNS01 splits the DNS-01 subjects in held off the record. held are the
// domains of hosts that still use Managed DNS but got no policy this time
// (missing credentials): the policy in Caddy may be all that renews them, so
// it stays, and stays recorded.
func (a automationSubjects) holdDNS01(held []string) (removable, kept automationSubjects) {
	removable, kept = automationSubjects{}, automationSubjects{}
	for kind, names := range a {
		for _, name := range names {
			if kind == "dns01" && slices.Contains(held, name) {
				kept[kind] = append(kept[kind], name)
			} else {
				removable[kind] = append(removable[kind], name)
			}
		}
	}
	return removable, kept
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
// after upgrading, when nothing is recorded yet: the internal-CA subjects in
// the live config that belong to a proxy host on this server. That cleans up
// a policy already stale from #307 (its domain moved off the internal-CA host
// to another proxy host). Advanced-route and redirection domains are excluded:
// they may come from a Caddyfile import, and have no Internal CA setting an
// administrator could turn on to keep the policy.
//
// DNS-01 subjects are not seeded. A Caddyfile import can turn a site with
// `tls { dns … }` into a proxy host without Managed DNS, which looks exactly
// like a stale one. Leaving a stale DNS-01 policy does no harm (renewals keep
// working); removing a needed one only shows when a renewal fails.
func seedAutomationSubjects(existing []any, ownedDomains map[string]bool) automationSubjects {
	var names []string
	for _, policy := range existing {
		m, ok := policy.(map[string]any)
		if !ok || automationPolicyKind(m) != "internal" {
			continue
		}
		subs, _ := m["subjects"].([]any)
		for _, sub := range subs {
			if name, ok := sub.(string); ok && ownedDomains[strings.ToLower(name)] {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return automationSubjects{}
	}
	slices.Sort(names)
	return automationSubjects{"internal": slices.Compact(names)}
}

// proxyHostDomains is the lowercase domain set of a server's proxy hosts,
// for upgrade seeding.
func proxyHostDomains(proxies []models.ProxyHost) map[string]bool {
	out := map[string]bool{}
	for _, p := range proxies {
		for _, d := range p.DomainList() {
			out[strings.ToLower(d)] = true
		}
	}
	return out
}

// recordedAutomationSubjects resolves the record a full sync should
// reconcile against: the stored record, or — first sync after upgrading —
// a seed from the live policies in cfg. cfg is the live config, before
// applyAutomationPolicies runs on it.
//
// A server CaddyUI never synced is not an upgrade: its live policies were
// there before CaddyUI (a running Caddy adopted with Import from Caddy), so
// nothing is seeded and they are all kept.
func (s *Server) recordedAutomationSubjects(serverID int64, cfg map[string]any, proxies []models.ProxyHost) automationSubjects {
	if recorded, ok := s.automationPolicySubjectsWritten(serverID); ok {
		return recorded
	}
	if !s.syncedBefore(serverID) {
		return automationSubjects{}
	}
	return seedAutomationSubjects(automationPoliciesOf(cfg), proxyHostDomains(proxies))
}

// syncedBefore reports whether the Activity Log holds a successful full sync
// of the server. When its retention removed them all the answer is no, and a
// stale policy is kept rather than a wanted one removed.
func (s *Server) syncedBefore(serverID int64) bool {
	if s == nil || s.DB == nil {
		return false
	}
	var one int
	return s.DB.QueryRow(`SELECT 1 FROM activity_log WHERE server_id = ? AND action = 'sync_applied' LIMIT 1`, serverID).Scan(&one) == nil
}

// droppedAutomationSubjects is what mergeAutomationPoliciesMode removes from
// existing: recorded subjects of the same kind that incoming does not name.
func droppedAutomationSubjects(existing []any, incoming []map[string]any, recorded automationSubjects) automationSubjects {
	claimed := map[string]bool{}
	for _, p := range incoming {
		subs, _ := p["subjects"].([]any)
		for _, sub := range subs {
			if name, ok := sub.(string); ok {
				claimed[name] = true
			}
		}
	}
	out := automationSubjects{}
	for _, policy := range existing {
		m, _ := policy.(map[string]any)
		kind := automationPolicyKind(m)
		if kind == "" {
			continue
		}
		subs, _ := m["subjects"].([]any)
		for _, sub := range subs {
			name, ok := sub.(string)
			if ok && !claimed[name] && slices.Contains(recorded[kind], name) && !slices.Contains(out[kind], name) {
				out[kind] = append(out[kind], name)
			}
		}
	}
	return out
}

// maxLoggedPolicySubjects caps the domains named in one cleanup entry.
const maxLoggedPolicySubjects = 50

// logAutomationPolicyCleanup writes one Activity Log entry naming the domains
// a sync took out of CaddyUI's internal-CA / DNS-01 policies, so an
// administrator can see why a domain moved to another certificate.
func (s *Server) logAutomationPolicyCleanup(serverID int64, dropped automationSubjects) {
	if s == nil || s.DB == nil || !dropped.hasSubjects() {
		return
	}
	var parts []string
	for _, k := range []struct{ kind, label string }{{"internal", "internal CA"}, {"dns01", "DNS-01"}} {
		names := slices.Sorted(slices.Values(dropped[k.kind]))
		if len(names) == 0 {
			continue
		}
		more := ""
		if n := len(names) - maxLoggedPolicySubjects; n > 0 {
			names, more = names[:maxLoggedPolicySubjects], fmt.Sprintf(" and %d more", n)
		}
		parts = append(parts, k.label+": "+strings.Join(names, ", ")+more)
	}
	_ = models.LogActivity(s.DB, serverID, activitySystemActor, "sync_tls_policy_cleanup", "",
		"removed from certificate policies no host uses any more: "+strings.Join(parts, "; "), true)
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
