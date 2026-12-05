// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1022: stored chain probe for ACME-managed certificates and auto-managed
// hosts.
//
// T-1013 flags P-256 CA chains for custom certificates from a stored probe,
// but ACME certificates were only checked by the live-status panel, so the
// Certificates list and the dashboard never named them. The scheduled
// certificate probe pass (StartCustomCertificateProbes and the Refresh status
// button) now also dials every managed certificate and every auto-managed
// domain on each managed server and stores, per server, one JSON document
// mapping the probed name to the P-256 CAs Caddy served in its chain.
//
// Only a chain whose leaf covers the probed name is recorded: a mismatch
// means Caddy answered with some other certificate, whose chain says nothing
// about this host.

const managedChainProbeSettingPrefix = "managed_chain_probe_"

// managedChainResult is what one handshake revealed for one name.
type managedChainResult struct {
	P256CAs   []string  `json:"p256_cas,omitempty"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

func managedChainProbeKey(serverID int64) string {
	return managedChainProbeSettingPrefix + strconv.FormatInt(serverID, 10)
}

func normalizeProbeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// managedChainProbeNames lists the names to dial on one server: the probe
// name of every ACME-managed certificate, then every auto-managed domain
// (wildcard hosts become a synthetic child name, as for managed certs).
func managedChainProbeNames(certs []models.Certificate, hosts []models.ProxyHost, redirs []models.RedirectionHost, raws []models.RawRoute) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = normalizeProbeName(n)
		if strings.HasPrefix(n, "*.") {
			n = "caddyui-probe." + strings.TrimPrefix(n, "*.")
		}
		if n == "" || seen[n] || strings.ContainsAny(n, " /:{}") {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, c := range certs {
		if c.Source == models.CertSourceManaged {
			// T-1028: every name on the certificate, not one stand-in.
			for _, n := range managedCertificateProbeNames(c) {
				add(n)
			}
		}
	}
	for _, d := range collectAutoManagedDomains(certs, nil, hosts, redirs, raws) {
		add(d.Domain)
	}
	sort.Strings(out)
	return out
}

// managedChainMinGap is the shortest interval between two chain probe
// passes on one server; a manual Refresh inside it skips the chain part.
const managedChainMinGap = 5 * time.Minute

// managedChainProbeTarget is the node's address on 443. Unlike custom
// certificate probes it never falls back to dialling the host name itself:
// these names are every user-entered domain, and CaddyUI should not open
// outbound connections to them (review r1 finding 5).
func (s *Server) managedChainProbeTarget(serverID int64, name string) string {
	if s.certProbeTargetFn != nil {
		return s.certProbeTargetFn(serverID, name)
	}
	// The server's own admin URL only: caddyDialHost falls back to the
	// global client, which would probe the wrong node (review r2 finding 1).
	srv, err := models.GetCaddyServer(s.DB, serverID)
	if err != nil || srv == nil || strings.TrimSpace(srv.AdminURL) == "" {
		return ""
	}
	host := s.caddyDialHost(serverID)
	if host == "" {
		return ""
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "443")
}

// probeManagedChain dials serverID for name and reports the P-256 CAs.
func (s *Server) probeManagedChain(serverID int64, name string) managedChainResult {
	res := managedChainResult{CheckedAt: time.Now().UTC()}
	target := s.managedChainProbeTarget(serverID, name)
	if target == "" {
		res.Error = "no node address to probe"
		return res
	}
	chain, err := dialCertificateChain(target, name, customCertificateProbeTimeout)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if err := chain[0].VerifyHostname(name); err != nil {
		res.Error = "served certificate does not cover " + name
		return res
	}
	res.P256CAs = p256CAsInChain(chain)
	return res
}

// managedChainJobs returns the names to probe on a managed server.
func (s *Server) managedChainJobs(serverID int64) ([]string, error) {
	certs, err := models.ListCertificates(s.DB, serverID)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	hosts, err := models.ListProxyHosts(s.DB, serverID, 0, true, nil)
	if err != nil {
		return nil, fmt.Errorf("list proxy hosts: %w", err)
	}
	redirs, err := models.ListRedirectionHosts(s.DB, serverID, 0, true, nil)
	if err != nil {
		return nil, fmt.Errorf("list redirection hosts: %w", err)
	}
	raws, err := models.ListRawRoutes(s.DB, serverID, 0, true, nil)
	if err != nil {
		return nil, fmt.Errorf("list advanced routes: %w", err)
	}
	return managedChainProbeNames(certs, hosts, redirs, raws), nil
}

// storeManagedChainProbes replaces the stored document for serverID. Names
// no longer configured drop out because the whole map is rewritten.
func (s *Server) storeManagedChainProbes(serverID int64, results map[string]managedChainResult) error {
	if len(results) == 0 {
		return models.DeleteSetting(s.DB, managedChainProbeKey(serverID))
	}
	raw, err := json.Marshal(results)
	if err != nil {
		return err
	}
	return models.SetSetting(s.DB, managedChainProbeKey(serverID), string(raw))
}

// managedChainProbesFor returns the stored map for serverID (never nil).
func (s *Server) managedChainProbesFor(serverID int64) map[string]managedChainResult {
	out := map[string]managedChainResult{}
	raw, err := models.GetSetting(s.DB, managedChainProbeKey(serverID))
	if err != nil || strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

// managedCertificateProbeNames lists every name to dial for an ACME-managed
// certificate (T-1028, review r1 finding 3): wildcards become a synthetic
// child name, as managedCertificateProbeName does.
func managedCertificateProbeNames(c models.Certificate) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range c.DomainList() {
		d = normalizeProbeName(d)
		if strings.HasPrefix(d, "*.") {
			d = "caddyui-probe." + strings.TrimPrefix(d, "*.")
		}
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// managedCertificateChainP256 unions the stored P-256 CAs over every name on
// a managed certificate and returns the newest check time among the names
// that were probed (zero if none was).
func managedCertificateChainP256(probes map[string]managedChainResult, c models.Certificate) ([]string, time.Time) {
	seen := map[string]bool{}
	var cas []string
	var at time.Time
	for _, n := range managedCertificateProbeNames(c) {
		r, ok := probes[n]
		if !ok {
			continue
		}
		if r.CheckedAt.After(at) {
			at = r.CheckedAt
		}
		for _, ca := range r.P256CAs {
			if !seen[ca] {
				seen[ca] = true
				cas = append(cas, ca)
			}
		}
	}
	return cas, at
}

// managedChainCheckedAt is when name was last probed (zero if never).
func managedChainCheckedAt(probes map[string]managedChainResult, name string) time.Time {
	name = normalizeProbeName(name)
	if strings.HasPrefix(name, "*.") {
		name = "caddyui-probe." + strings.TrimPrefix(name, "*.")
	}
	return probes[name].CheckedAt
}

// managedChainProbeStale reports whether a current name has no stored
// result, so a Refresh inside managedChainMinGap still probes a host or
// certificate added since the last pass (T-1028, review r2 finding 2).
func managedChainProbeStale(stored map[string]managedChainResult, names []string) bool {
	for _, n := range names {
		if _, ok := stored[n]; !ok {
			return true
		}
	}
	return false
}

// managedChainP256 looks up the stored P-256 CAs for a managed certificate
// or auto-managed domain.
func managedChainP256(probes map[string]managedChainResult, name string) []string {
	name = normalizeProbeName(name)
	if strings.HasPrefix(name, "*.") {
		name = "caddyui-probe." + strings.TrimPrefix(name, "*.")
	}
	return probes[name].P256CAs
}

// managedP256CAHosts lists the visible ACME-managed certificate domains and
// auto-managed domains whose stored chain has a P-256 CA. Callers pass only
// rows the viewer can already see.
func managedP256CAHosts(probes map[string]managedChainResult, certs []models.Certificate, hosts []models.ProxyHost, redirs []models.RedirectionHost, raws []models.RawRoute) []string {
	if len(probes) == 0 {
		return nil
	}
	var out []string
	for _, c := range certs {
		if c.Source != models.CertSourceManaged {
			continue
		}
		// T-1028: each name is judged by its own dial; a name never
		// probed falls back to the certificate's other names, which
		// share one chain.
		cas, _ := managedCertificateChainP256(probes, c)
		if len(cas) == 0 {
			continue
		}
		for _, d := range c.DomainList() {
			n := normalizeProbeName(d)
			if strings.HasPrefix(n, "*.") {
				n = "caddyui-probe." + strings.TrimPrefix(n, "*.")
			}
			if r, ok := probes[n]; ok && r.Error == "" && len(r.P256CAs) == 0 {
				continue
			}
			out = append(out, d)
		}
	}
	for _, d := range collectAutoManagedDomains(certs, nil, hosts, redirs, raws) {
		if len(managedChainP256(probes, d.Domain)) > 0 {
			out = append(out, d.Domain)
		}
	}
	return out
}

// cleanupManagedChainProbes drops stored chain probes for servers that are
// gone or no longer managed (T-1028, review r1 finding 8).
func (s *Server) cleanupManagedChainProbes(servers []models.CaddyServer) error {
	keep := map[string]bool{}
	for _, srv := range servers {
		if srv.Type == models.CaddyServerTypeManaged {
			keep[managedChainProbeKey(srv.ID)] = true
		}
	}
	rows, err := s.DB.Query("SELECT `key` FROM settings WHERE `key` LIKE ?", managedChainProbeSettingPrefix+"%")
	if err != nil {
		return err
	}
	var drop []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return err
		}
		if !keep[k] && strings.HasPrefix(k, managedChainProbeSettingPrefix) {
			drop = append(drop, k)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, k := range drop {
		if err := models.DeleteSetting(s.DB, k); err != nil {
			return err
		}
		if id, err := strconv.ParseInt(strings.TrimPrefix(k, managedChainProbeSettingPrefix), 10, 64); err == nil {
			delete(s.chainProbeAt, id)
		}
	}
	return nil
}

// mergeHostNames sorts and de-duplicates host name lists.
func mergeHostNames(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, n := range l {
			if n = strings.TrimSpace(n); n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}
