// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #179: managed CNAME records for proxy hosts.
//
// Each Caddy server has a default record type for its proxy hosts, set by
// an administrator under Settings → DNS:
//   - A, the default: a record at the server's public IP, exactly as before;
//   - CNAME: a record pointing at a host name an external DDNS client keeps
//     current, plus that CNAME target.
// A proxy host may override the type, and an administrator may override the
// target for one host.
//
// Non-admin accounts never choose a target: the records live in the
// administrator's zone, so a tenant pointing a name at an arbitrary host is
// exactly what must not happen. They may pick A or CNAME for their own hosts
// only when the administrator allows it for that server. Every rule is
// enforced here, server-side, against the host's own server, never the
// server selected in the UI.
//
// Ownership follows the existing managed-record rules: CaddyUI deletes only
// the record IDs it stored for the row, and it never deletes or overwrites a
// record it doesn't recognise. DNS forbids a CNAME next to any other record
// of the same name, so a CNAME is written only once a lookup shows the name
// holds nothing but CaddyUI's own records.
//
// Review round 2:
//   - A record that can't be removed stays on the row and is retried.
//   - A name left without a record is recorded in DNSRecordProblem and redone
//     on the next save.
//   - A change the host merely inherits (an administrator changed the default)
//     that can't be written keeps the current records instead of locking the
//     host's form.

// dnsRecordSpec is what a proxy host's managed records should hold.
type dnsRecordSpec struct {
	Type    string // dns.RecordTypeA or dns.RecordTypeCNAME
	Content string // A: the server's public IP ("" if unset); CNAME: target host name ("" if unset)
	// Note explains a fallback: an inherited CNAME at a zone apex the
	// provider can't hold becomes an A record at the server's IP.
	Note string
}

// normalizeDNSRecordType maps a submitted record type to its stored form:
// "" (inherit), "A" or "CNAME". ok is false for anything else.
func normalizeDNSRecordType(v string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "":
		return "", true
	case dns.RecordTypeA:
		return dns.RecordTypeA, true
	case dns.RecordTypeCNAME:
		return dns.RecordTypeCNAME, true
	}
	return "", false
}

// serverDNSDefaults returns serverID's default record type (always "A" or
// "CNAME"), its default CNAME target and whether non-admin accounts may pick
// the record type. An unknown server reads as the pre-#179 defaults.
func (s *Server) serverDNSDefaults(serverID int64) (recordType, target string, tenantChoice bool) {
	recordType = dns.RecordTypeA
	if serverID <= 0 {
		return recordType, "", false
	}
	srv, err := models.GetCaddyServer(s.DB, serverID)
	if err != nil || srv == nil {
		return recordType, "", false
	}
	if strings.EqualFold(strings.TrimSpace(srv.DNSRecordType), dns.RecordTypeCNAME) {
		recordType = dns.RecordTypeCNAME
	}
	return recordType, dns.NormalizeHostname(srv.DNSCNAMETarget), srv.DNSTenantRecordType
}

// proxyApexName returns the first of p's names that is the apex of its
// managed zone, or "".
func proxyApexName(p *models.ProxyHost) string {
	zoneName := p.DNSZoneName
	if zoneName == "" {
		zoneName = p.DNSZoneID
	}
	for _, d := range p.DomainList() {
		if name := dns.NormalizeHostname(d); dns.IsApex(name, zoneName) {
			return name
		}
	}
	return ""
}

// proxyDNSRecordSpec resolves the record a proxy host on serverID should
// have: the host's override when set, else the server's default. serverID
// must be the host's own server (review round 2: never the UI selection).
//
// An inherited CNAME default on a host with a zone-apex name, at a provider
// that can't hold an apex CNAME, falls back to an A record when the server
// has a public IP. An explicit per-host CNAME is never rewritten: the save
// is refused instead.
func (s *Server) proxyDNSRecordSpec(serverID int64, p *models.ProxyHost) dnsRecordSpec {
	defType, defTarget, _ := s.serverDNSDefaults(serverID)
	override, _ := normalizeDNSRecordType(p.DNSRecordType)
	rtype := defType
	if override != "" {
		rtype = override
	}
	ip := strings.TrimSpace(s.serverIPFor(serverID))
	if rtype == dns.RecordTypeCNAME {
		if override == "" && ip != "" && p.DNSProvider != "" && !dns.SupportsApexCNAME(p.DNSProvider) {
			if apex := proxyApexName(p); apex != "" {
				return dnsRecordSpec{Type: dns.RecordTypeA, Content: ip, Note: fmt.Sprintf(
					"%s is the apex of its zone, and this DNS provider can't hold a CNAME there, so this host gets an A record at the server's public IP instead of the server's default CNAME.", apex)}
			}
		}
		target := dns.NormalizeHostname(p.DNSCNAMETarget)
		if target == "" {
			target = defTarget
		}
		return dnsRecordSpec{Type: dns.RecordTypeCNAME, Content: target}
	}
	return dnsRecordSpec{Type: dns.RecordTypeA, Content: ip}
}

// managedDNSRecordSpec describes the records the row's DNSRecordID holds.
// Rows written before issue #179 carry no type and are A records. An A
// record's address is not stored (the IP-retarget job keeps it current).
func managedDNSRecordSpec(p *models.ProxyHost) dnsRecordSpec {
	if strings.EqualFold(strings.TrimSpace(p.DNSManagedType), dns.RecordTypeCNAME) {
		return dnsRecordSpec{Type: dns.RecordTypeCNAME, Content: dns.NormalizeHostname(p.DNSManagedTarget)}
	}
	return dnsRecordSpec{Type: dns.RecordTypeA}
}

// managedDNSContentOf is what old's managed records hold: the CNAME target,
// or for A records the IP of the host's server.
func (s *Server) managedDNSContentOf(old *models.ProxyHost, serverID int64) string {
	if applied := managedDNSRecordSpec(old); applied.Type == dns.RecordTypeCNAME {
		return applied.Content
	}
	return strings.TrimSpace(s.serverIPFor(serverID))
}

// dnsRecordSpecChanged reports whether the records described by applied must
// be replaced to match desired: a different type, or a CNAME whose target
// moved. A → A is never a change here; address changes stay with the
// IP-retarget job, exactly as before.
func dnsRecordSpecChanged(applied, desired dnsRecordSpec) bool {
	if applied.Type != desired.Type {
		return true
	}
	return desired.Type == dns.RecordTypeCNAME && dns.NormalizeHostname(applied.Content) != dns.NormalizeHostname(desired.Content)
}

// applyDNSRecordPrefsForm sets p.DNSRecordType and p.DNSCNAMETarget from the
// submitted form under the issue #179 permission model. It starts from the
// stored row (old; nil on create), so a field the requester may not change
// keeps its value whatever the request carried:
//   - an administrator may set both;
//   - anyone else may set the record type only when serverID allows it, and
//     never the target — a forged dns_cname_target is ignored.
//
// serverID is the host's own server. It returns a form error for a
// malformed value.
func (s *Server) applyDNSRecordPrefsForm(r *http.Request, cu *models.User, serverID int64, old, p *models.ProxyHost) string {
	p.DNSRecordType, p.DNSCNAMETarget = "", ""
	if old != nil {
		p.DNSRecordType, p.DNSCNAMETarget = old.DNSRecordType, old.DNSCNAMETarget
	}
	isAdmin := isDNSRecordAdmin(cu)
	_, _, tenantChoice := s.serverDNSDefaults(serverID)
	if vals, posted := r.PostForm["dns_record_type"]; posted && len(vals) > 0 && (isAdmin || tenantChoice) {
		rt, ok := normalizeDNSRecordType(vals[0])
		if !ok {
			return "Unknown DNS record type. Choose the server default, A or CNAME."
		}
		p.DNSRecordType = rt
	}
	if vals, posted := r.PostForm["dns_cname_target"]; posted && len(vals) > 0 && isAdmin {
		target := strings.TrimSpace(vals[0])
		if target != "" {
			norm, err := dns.ValidateCNAMETarget(target)
			if err != nil {
				return "Invalid CNAME target: " + err.Error() + "."
			}
			target = norm
		}
		p.DNSCNAMETarget = target
	}
	return ""
}

// isDNSRecordAdmin is the issue #179 role test: the same Role check as
// requireAdmin (the legacy IsAdmin flag alone grants nothing here).
func isDNSRecordAdmin(cu *models.User) bool {
	return cu != nil && cu.Role == models.RoleAdmin
}

// validateProxyDNSRecord is the check for the record CaddyUI is about to
// write for p on serverID. For an A record the server needs a public IP. For
// a CNAME the server IP is not needed; instead:
//   - the provider must support CNAME records;
//   - a valid target must be set;
//   - the target must not be one of the host's own names (a loop);
//   - no name may be the zone apex unless the provider flattens apex CNAMEs
//     (Cloudflare).
func (s *Server) validateProxyDNSRecord(serverID int64, p *models.ProxyHost) string {
	if p.DNSProvider == "" || p.DNSZoneID == "" || p.DNSSkipRecord {
		return ""
	}
	spec := s.proxyDNSRecordSpec(serverID, p)
	if spec.Type != dns.RecordTypeCNAME {
		if spec.Content != "" {
			return ""
		}
		return "Managed DNS cannot create a public A record because this Caddy server has no public IP configured. Set its public IP under Settings → DNS, use a CNAME record instead (record type CNAME, with a target), or turn off “Create public DNS records” to use DNS-01 only."
	}
	providerName := p.DNSProvider
	if d, ok := dns.Lookup(p.DNSProvider); ok {
		providerName = d.DisplayName
	}
	if !dns.SupportsCNAME(p.DNSProvider) {
		return fmt.Sprintf("%s can't create CNAME records through CaddyUI. Set this host's DNS record type to A, or turn off “Create public DNS records”.", providerName)
	}
	if spec.Content == "" {
		return "This host would get a CNAME record, but no CNAME target is set for this Caddy server. An administrator sets it under Settings → DNS, or set this host's DNS record type to A."
	}
	target, err := dns.ValidateCNAMETarget(spec.Content)
	if err != nil {
		return "Invalid CNAME target: " + err.Error() + "."
	}
	zoneName := p.DNSZoneName
	if zoneName == "" {
		zoneName = p.DNSZoneID
	}
	for _, d := range p.DomainList() {
		name := dns.NormalizeHostname(d)
		if name == target {
			return fmt.Sprintf("%q can't be a CNAME pointing at itself: it is the CNAME target. Set this host's DNS record type to A (that is the record your DDNS client keeps current), or turn off “Create public DNS records”.", name)
		}
		if dns.IsApex(name, zoneName) && !dns.SupportsApexCNAME(p.DNSProvider) {
			why := "Set this host's DNS record type to A, or turn off “Create public DNS records” and manage the apex record yourself."
			if p.DNSRecordType == "" {
				why = "This host follows the server's CNAME default, which falls back to an A record at the apex, but this server has no public IP. Set one under Settings → DNS, set this host's DNS record type to A, or turn off “Create public DNS records”."
			}
			return fmt.Sprintf("%q is the apex of the zone %q, and %s can't hold a CNAME there (DNS reserves the apex for the zone's own SOA and NS records; Cloudflare is the one provider CaddyUI supports that flattens an apex CNAME). %s", name, dns.NormalizeHostname(zoneName), providerName, why)
		}
	}
	return ""
}

// tenantDDNSNameProblem refuses a non-admin account a managed record at a
// name hosts point at as a CNAME target:
//   - any Caddy server's default target;
//   - any per-host target an administrator set;
//   - ownTarget, the host's own target.
//
// That name is the one the administrator's DDNS client keeps current. A
// tenant's record there (an A next to the DDNS one, or a CNAME) would hijack
// or split every host that points at it.
//
// It applies to proxy hosts, redirections and advanced routes alike.
// Administrators are not limited: managing that record with CaddyUI is their
// call.
func (s *Server) tenantDDNSNameProblem(cu *models.User, names []string, managesRecords bool, ownTarget string) string {
	if isDNSRecordAdmin(cu) || !managesRecords || len(names) == 0 {
		return ""
	}
	targets := map[string]bool{}
	if t := dns.NormalizeHostname(ownTarget); t != "" {
		targets[t] = true
	}
	servers, err := models.ListCaddyServers(s.DB)
	if err != nil {
		return "Could not check the DNS names in use; try again."
	}
	for _, sr := range servers {
		if t := dns.NormalizeHostname(sr.DNSCNAMETarget); t != "" {
			targets[t] = true
		}
	}
	hostTargets, err := models.ListProxyHostCNAMETargets(s.DB)
	if err != nil {
		return "Could not check the DNS names in use; try again."
	}
	for _, t := range hostTargets {
		if t = dns.NormalizeHostname(t); t != "" {
			targets[t] = true
		}
	}
	for _, d := range names {
		if name := dns.NormalizeHostname(d); targets[name] {
			return fmt.Sprintf("Not allowed for a non-admin account: %q is a CNAME target other hosts point at, so its DNS record is managed by an administrator. Turn off “Create public DNS records” for it, or ask an administrator.", name)
		}
	}
	return ""
}

// ownedDNSRecords describes the records a row created, so a lookup at one of
// its names can tell CaddyUI's own records from anyone else's. Provider IDs
// are compared first; type plus content is the fallback for providers whose
// lookup IDs are not byte-identical to the ones create returned (Route 53's
// encoded record sets, Namecheap's TYPE|NAME|VALUE after normalisation).
// For GoDaddy and Gandi an ID names the whole type+name set, so it proves
// nothing on its own and only type plus content counts (review round 2).
type ownedDNSRecords struct {
	ids        map[string]bool
	names      map[string]bool
	rtype      string
	content    string
	nameScoped bool
}

// ownedDNSRecordsOf returns old's managed records, or nil when it has none.
// serverID is the host's server; it resolves the address an A record holds.
func (s *Server) ownedDNSRecordsOf(old *models.ProxyHost, serverID int64) *ownedDNSRecords {
	if old == nil || old.DNSRecordID == "" {
		return nil
	}
	o := &ownedDNSRecords{ids: map[string]bool{}, names: map[string]bool{}, nameScoped: dns.IsNameScoped(old.DNSProvider)}
	for _, id := range splitDNSRecordIDs(old.DNSRecordID) {
		o.ids[id] = true
	}
	for _, d := range old.DomainList() {
		o.names[dns.NormalizeHostname(d)] = true
	}
	o.rtype = managedDNSRecordSpec(old).Type
	o.content = s.managedDNSContentOf(old, serverID)
	return o
}

func (o *ownedDNSRecords) owns(fqdn string, rec dns.Record) bool {
	if o == nil || !o.names[dns.NormalizeHostname(fqdn)] {
		return false
	}
	if rec.ID != "" && o.ids[rec.ID] && !o.nameScoped {
		return true
	}
	return o.content != "" && strings.EqualFold(strings.TrimSpace(rec.Type), o.rtype) && dns.SameContent(rec.Content, o.content)
}

// sameDNSZone reports whether old's records live where p's will: same
// provider, credential profile and zone. Only then can old's records be
// recognised (and are they deleted) at p's names.
func sameDNSZone(old, p *models.ProxyHost) bool {
	return old != nil && old.DNSProvider == p.DNSProvider && old.DNSProfileID == p.DNSProfileID && old.DNSZoneID == p.DNSZoneID
}

// foreignDNSRecordsAt lists the records at fqdn that owned does not account
// for. Every type counts: a CNAME cannot share its name with any record.
func foreignDNSRecordsAt(client dns.Provider, zone dns.Zone, fqdn string, owned *ownedDNSRecords) ([]dns.Record, error) {
	recs, err := client.FindRecord(zone, fqdn)
	if err != nil {
		return nil, err
	}
	var out []dns.Record
	for _, rec := range recs {
		if !owned.owns(fqdn, rec) {
			out = append(out, rec)
		}
	}
	return out, nil
}

// verifiedDNSZone resolves the zone a request names (review round 3). When
// the provider has a zone allow-list, the ID must be one of the provider's
// zones, the submitted name must be that zone's name, and that zone must be
// allowed. Otherwise an allowed zone name paired with an excluded zone's ID
// would reach the excluded zone. Without an allow-list every zone is
// allowed, so nothing is looked up. It returns a refusal when the pair
// doesn't hold.
func (s *Server) verifiedDNSZone(providerID, profileID, zoneID, zoneName string) (dns.Zone, string) {
	zone := dns.Zone{ID: zoneID, Name: zoneName}
	if zone.Name == "" {
		zone.Name = zoneID
	}
	if providerID == "" || zoneID == "" || len(s.zoneAllowlistFor(providerID, profileID)) == 0 {
		return zone, ""
	}
	client := s.dnsClientFor(providerID, profileID)
	if client == nil {
		return zone, ""
	}
	zones, err := client.ListZones()
	if err != nil {
		log.Printf("DNS %s: list zones to check zone %q: %v", providerID, zoneID, err)
		return zone, "Could not check the selected DNS zone with the provider (the CaddyUI log has the details); try again."
	}
	for _, z := range zones {
		if z.ID != zoneID {
			continue
		}
		if zoneName != "" && dns.NormalizeHostname(zoneName) != dns.NormalizeHostname(z.Name) {
			break
		}
		if !s.zoneAllowedFor(providerID, profileID, z.Name) {
			return zone, "The selected DNS zone is not in this provider's allow-list."
		}
		return dns.Zone{ID: z.ID, Name: z.Name}, ""
	}
	return zone, "The selected DNS zone does not match the provider's zones; pick the zone again."
}

// cnameConflictProblem looks up every name of p before a CNAME is written
// and returns a form error when one already holds a record CaddyUI doesn't
// recognise, or when the lookup fails. "" means every name is clear.
func (s *Server) cnameConflictProblem(p *models.ProxyHost, owned *ownedDNSRecords) string {
	client := s.dnsClientFor(p.DNSProvider, p.DNSProfileID)
	if client == nil {
		return ""
	}
	zone := dns.Zone{ID: p.DNSZoneID, Name: p.DNSZoneName}
	if zone.Name == "" {
		zone.Name = zone.ID
	}
	if !s.zoneAllowedFor(p.DNSProvider, p.DNSProfileID, zone.Name) {
		return "" // the create path refuses an excluded zone on its own
	}
	for _, d := range p.DomainList() {
		fqdn := dns.NormalizeHostname(d)
		foreign, err := foreignDNSRecordsAt(client, zone, fqdn, owned)
		if err != nil {
			log.Printf("DNS %s: look up existing records at %s before writing a CNAME: %v", p.DNSProvider, fqdn, err)
			return fmt.Sprintf("Could not check the existing DNS records for %s (the provider lookup failed; the CaddyUI log has the details). A CNAME can't share its name with any other record, so CaddyUI checks first. Try again, or set this host's DNS record type to A.", fqdn)
		}
		if len(foreign) > 0 {
			msg := fmt.Sprintf("%s already has %s that CaddyUI doesn't recognise. A CNAME can't share its name with any other record, and CaddyUI never deletes or overwrites records it didn't create. Remove them in your DNS provider's console and save again, or set this host's DNS record type to A.", fqdn, describeRecordTypes(foreign))
			if dns.IsApex(fqdn, zone.Name) {
				msg += " At a zone apex these are usually the domain's mail (MX) and verification (TXT) records, which must stay; even a provider that flattens an apex CNAME (Cloudflare) can't take one next to them here, so use record type A for this host."
			}
			return msg
		}
	}
	return ""
}

// describeRecordTypes renders "an A record" / "A and TXT records". Contents
// are left out on purpose: the message can reach a non-admin account.
func describeRecordTypes(recs []dns.Record) string {
	seen := map[string]bool{}
	var types []string
	for _, r := range recs {
		t := strings.ToUpper(strings.TrimSpace(r.Type))
		if t == "" {
			t = "unknown"
		}
		if !seen[t] {
			seen[t] = true
			types = append(types, t)
		}
	}
	sort.Strings(types)
	if len(recs) == 1 {
		article := "a"
		if strings.ContainsAny(types[0][:1], "AEFHILMNORSXu") { // "an A", "an MX", "an unknown"; "a CNAME", "a TXT"
			article = "an"
		}
		return article + " " + types[0] + " record"
	}
	return strings.Join(types, " and ") + " records"
}

// missingNamesProblem renders the DNSRecordProblem for names left without a
// record. why is tenant-safe text, never a provider's raw error.
func missingNamesProblem(rtype string, names []string, why string) string {
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("No %s record for %s: %s. CaddyUI tries again on the next save.", rtype, strings.Join(names, ", "), why)
}

// joinProblems joins non-empty problem texts.
func joinProblems(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

// dnsCreateProxyRecords writes the managed records for every name of p as
// its record spec says. It stores the record IDs, what they hold, and the
// problem (names left without a record), and returns that problem ("" when
// every name got its record).
//
// A records go through the pre-#179 path. For a CNAME each name is looked
// up first, and a name holding a record CaddyUI doesn't recognise is skipped:
// the save-time check already refused that case, so this is the last line
// for races and background jobs. owned names the records this row held a
// moment ago, so a lookup that still lists them is not mistaken for someone
// else's.
//
// expect is nil on the request path. A background job passes the row's DNS
// columns as it read them (review round 3): the result is stored only while
// the row still holds them, so a save that ran meanwhile is never
// overwritten (see dnsJobLostRace).
func (s *Server) dnsCreateProxyRecords(serverID, hostID int64, p *models.ProxyHost, owned *ownedDNSRecords, expect *models.DNSRowState) string {
	spec := s.proxyDNSRecordSpec(serverID, p)
	zoneName := p.DNSZoneName
	if zoneName == "" {
		zoneName = p.DNSZoneID
	}
	persist := func(ids []string, problem string) string {
		target := ""
		if spec.Type == dns.RecordTypeCNAME {
			target = spec.Content
		}
		managedType := spec.Type
		if len(ids) == 0 {
			managedType, target = "", ""
		}
		if expect != nil {
			ok, err := models.UpdateProxyHostDNSManagedRecordIf(s.DB, hostID, *expect, p.DNSProvider, p.DNSZoneID, zoneName, strings.Join(ids, ","), managedType, target, problem)
			if err != nil {
				log.Printf("DNS %s: store record IDs for host %d: %v", p.DNSProvider, hostID, err)
			}
			if !ok {
				return s.dnsJobLostRace(p.DNSProvider, p.DNSProfileID, p.DNSZoneID, zoneName, ids)
			}
			return problem
		}
		if err := models.UpdateProxyHostDNSManagedRecord(s.DB, hostID, p.DNSProvider, p.DNSZoneID, zoneName, strings.Join(ids, ","), managedType, target, problem); err != nil {
			log.Printf("DNS %s: store record IDs for host %d: %v", p.DNSProvider, hostID, err)
		}
		return problem
	}
	if p.DNSProvider == "" || p.DNSZoneID == "" {
		return ""
	}
	if spec.Type != dns.RecordTypeCNAME {
		var ids, missing []string
		for _, fqdn := range p.DomainList() {
			recID, _ := s.dnsCreateRecordForFQDN(serverID, p.DNSProvider, p.DNSProfileID, p.DNSZoneID, p.DNSZoneName, fqdn)
			if recID == "" {
				missing = append(missing, dns.NormalizeHostname(fqdn))
				continue
			}
			ids = append(ids, recID)
		}
		return persist(ids, missingNamesProblem(dns.RecordTypeA, missing, "the DNS provider refused it or managed DNS is not fully configured (the CaddyUI log has the details)"))
	}

	names := make([]string, 0, len(p.DomainList()))
	for _, d := range p.DomainList() {
		names = append(names, dns.NormalizeHostname(d))
	}
	if problem := s.validateProxyDNSRecord(serverID, p); problem != "" {
		log.Printf("DNS %s: not creating CNAME records for host %d: %s", p.DNSProvider, hostID, problem)
		return persist(nil, problem)
	}
	client := s.dnsClientFor(p.DNSProvider, p.DNSProfileID)
	if client == nil {
		return persist(nil, missingNamesProblem(dns.RecordTypeCNAME, names, "the DNS credentials for this provider are not configured"))
	}
	zone := dns.Zone{ID: p.DNSZoneID, Name: zoneName}
	if !s.zoneAllowedFor(p.DNSProvider, p.DNSProfileID, zone.Name) {
		log.Printf("DNS %s: zone %q not in allow-list — skipping CNAME creation for host %d", p.DNSProvider, zone.Name, hostID)
		return persist(nil, missingNamesProblem(dns.RecordTypeCNAME, names, "the zone is not in the DNS provider's allow-list"))
	}
	var ids []string
	var lookupFailed, foreignAt, refused []string
	for _, fqdn := range names {
		foreign, err := foreignDNSRecordsAt(client, zone, fqdn, owned)
		if err != nil {
			log.Printf("DNS %s: look up %s before writing a CNAME: %v — skipped", p.DNSProvider, fqdn, err)
			lookupFailed = append(lookupFailed, fqdn)
			continue
		}
		if len(foreign) > 0 {
			log.Printf("DNS %s: %s holds %s CaddyUI doesn't recognise — not writing a CNAME there", p.DNSProvider, fqdn, describeRecordTypes(foreign))
			foreignAt = append(foreignAt, fqdn)
			continue
		}
		rec, err := client.CreateRecord(zone, fqdn, spec.Content, dns.RecordTypeCNAME, 0)
		if err != nil {
			log.Printf("DNS %s: create CNAME %s → %s: %v", p.DNSProvider, fqdn, spec.Content, err)
			refused = append(refused, fqdn)
			continue
		}
		ids = append(ids, rec.ID)
	}
	return persist(ids, joinProblems(
		missingNamesProblem(dns.RecordTypeCNAME, lookupFailed, "the provider lookup failed (the CaddyUI log has the details)"),
		missingNamesProblem(dns.RecordTypeCNAME, foreignAt, "the name holds records CaddyUI doesn't recognise, and a CNAME can't share its name"),
		missingNamesProblem(dns.RecordTypeCNAME, refused, "the DNS provider refused it (the CaddyUI log has the details)"),
	))
}

// dnsDeleteRecords removes a row's managed records (recordIDs, the stored
// CSV) and returns the IDs it could not remove together with a tenant-safe
// problem text. Those IDs are still CaddyUI's records: callers keep them on
// the row and try again later, rather than forgetting a record that then
// blocks every later save as "not recognised".
//
// expectContent is what CaddyUI wrote (a CNAME target or the server IP). For
// providers whose IDs name a whole type+name set (GoDaddy, Gandi), a set is
// deleted only when every value in it is expectContent:
//   - a set holding someone else's value as well is kept and reported;
//   - a set holding only someone else's values is no longer CaddyUI's, so it
//     is forgotten and left alone;
//   - an empty expectContent skips the check (the pre-#179 behaviour).
func (s *Server) dnsDeleteRecords(providerID, profileID, zoneID, zoneName, recordIDs, expectContent string) ([]string, string) {
	ids := splitDNSRecordIDs(recordIDs)
	if providerID == "" || len(ids) == 0 {
		return nil, ""
	}
	client := s.dnsClientFor(providerID, profileID)
	if client == nil {
		return ids, "CaddyUI could not remove its DNS record(s) because the credentials for this DNS provider are not configured."
	}
	zone := dns.Zone{ID: zoneID, Name: zoneName}
	if zone.Name == "" {
		zone.Name = zoneID
	}
	// v2.4.7: refuse to touch records in zones the allow-list excludes, even
	// for a cleanup. Review round 2: the records stay CaddyUI's (kept), not
	// forgotten.
	if !s.zoneAllowedFor(providerID, profileID, zone.Name) {
		log.Printf("DNS %s: zone %q not in allow-list — leaving records %s in place", providerID, zone.Name, recordIDs)
		return ids, fmt.Sprintf("CaddyUI left its DNS record(s) in %s because that zone is no longer in the provider's allow-list.", dns.NormalizeHostname(zone.Name))
	}
	var kept []string
	failed, shared := 0, 0
	for _, id := range ids {
		if dns.IsNameScoped(providerID) && expectContent != "" {
			fqdn, rtype, ok := dns.RecordSetOf(providerID, id, zone.Name)
			if ok {
				recs, err := client.FindRecord(zone, fqdn)
				if err != nil {
					log.Printf("DNS %s: look up %s before deleting record %s: %v", providerID, fqdn, id, err)
					kept, failed = append(kept, id), failed+1
					continue
				}
				ours, others := false, false
				for _, rec := range recs {
					if !strings.EqualFold(rec.Type, rtype) {
						continue
					}
					for _, v := range strings.Split(rec.Content, ",") {
						if dns.SameContent(v, expectContent) {
							ours = true
						} else if strings.TrimSpace(v) != "" {
							others = true
						}
					}
				}
				switch {
				case ours && others:
					log.Printf("DNS %s: record set %s also holds values CaddyUI doesn't recognise — not deleting it", providerID, id)
					kept, shared = append(kept, id), shared+1
					continue
				case !ours:
					log.Printf("DNS %s: record set %s no longer holds CaddyUI's value — forgetting it, not deleting", providerID, id)
					continue
				}
			}
		}
		if err := client.DeleteRecord(zone, id); err != nil {
			log.Printf("DNS %s: delete record %s: %v", providerID, id, err)
			kept, failed = append(kept, id), failed+1
		}
	}
	var problem string
	if failed > 0 {
		problem = fmt.Sprintf("CaddyUI could not remove %d of its old DNS record(s) (the CaddyUI log has the details); it keeps them and tries again on the next save.", failed)
	}
	if shared > 0 {
		problem = joinProblems(problem, fmt.Sprintf("%d old DNS record set(s) also hold values CaddyUI doesn't recognise, so CaddyUI left them in place; remove CaddyUI's value by hand in the provider's console.", shared))
	}
	return kept, problem
}

// dnsJobLostRace is what a background DNS job does when a save changed the
// row while the job ran (review round 3): it leaves the row as the save set
// it. Records the job created itself (newIDs) are removed again when the
// provider's IDs name single records. A GoDaddy/Gandi ID names a whole set
// the save may share, so those are left and reported instead. It returns
// the text for the Activity log.
func (s *Server) dnsJobLostRace(providerID, profileID, zoneID, zoneName string, newIDs []string) string {
	msg := "A save changed this entry's DNS records while the background DNS job ran, so the job left them as the save set them."
	if len(newIDs) == 0 {
		return msg
	}
	if !dns.IsNameScoped(providerID) {
		if kept, _ := s.dnsDeleteRecords(providerID, profileID, zoneID, zoneName, strings.Join(newIDs, ","), ""); len(kept) == 0 {
			return msg + fmt.Sprintf(" The %d record(s) the job had just written were removed again.", len(newIDs))
		}
	}
	return msg + fmt.Sprintf(" %d record(s) the job had just written may be left at the provider; check the zone in the provider's console.", len(newIDs))
}

// logDNSProblem puts a managed-DNS problem in the Activity log.
func (s *Server) logDNSProblem(serverID int64, actor, target, label, problem string) {
	if problem == "" {
		return
	}
	log.Printf("DNS: %s (%s): %s", target, label, problem)
	_ = models.LogActivity(s.DB, serverID, actor, "dns_record", target, label+": "+problem, false)
}

// proxyDNSUpdate is the managed-record part of a proxy-host edit.
type proxyDNSUpdate struct {
	serverID   int64 // the host's own server
	old        *models.ProxyHost
	desired    dnsRecordSpec
	needDelete bool
	needCreate bool
	owned      *ownedDNSRecords
	// keptBack explains why a change the host only inherits (the server's
	// default changed, or a retry) was not written: its records stay as
	// they are.
	keptBack string
}

// planProxyDNSUpdate decides what a proxy-host edit does with the managed
// records and returns a refusal for a change this save asks for that can't be
// written. It sets p.DNSRecordID to the stored IDs; the deletes happen only
// in proxyDNSDeleteOld, after every other check of the save has passed.
func (s *Server) planProxyDNSUpdate(serverID int64, old, p *models.ProxyHost) (*proxyDNSUpdate, string) {
	u := &proxyDNSUpdate{serverID: serverID, old: old}
	manages := p.DNSProvider != "" && p.DNSZoneID != "" && !p.DNSSkipRecord
	p.DNSRecordID = ""
	if old != nil {
		p.DNSRecordID = old.DNSRecordID
	}
	u.desired = s.proxyDNSRecordSpec(serverID, p)
	structural := old == nil
	if old != nil {
		structural = old.DNSProvider != p.DNSProvider || old.DNSProfileID != p.DNSProfileID || old.DNSZoneID != p.DNSZoneID ||
			old.DNSSkipRecord != p.DNSSkipRecord || !slices.Equal(old.DomainList(), p.DomainList())
	}
	specChanged := old != nil && old.DNSRecordID != "" && manages && dnsRecordSpecChanged(managedDNSRecordSpec(old), u.desired)
	retry := old != nil && manages && old.DNSRecordProblem != ""
	requested := structural || old.DNSRecordType != p.DNSRecordType || old.DNSCNAMETarget != p.DNSCNAMETarget
	u.needDelete = old != nil && old.DNSRecordID != "" && (!manages || structural || specChanged || retry)
	u.needCreate = manages && (old == nil || old.DNSRecordID == "" || u.needDelete)
	if sameDNSZone(old, p) {
		u.owned = s.ownedDNSRecordsOf(old, serverID)
	}
	if !u.needCreate {
		return u, ""
	}
	problem := s.validateProxyDNSRecord(serverID, p)
	if problem == "" && u.desired.Type == dns.RecordTypeCNAME {
		problem = s.cnameConflictProblem(p, u.owned)
	}
	if problem == "" {
		return u, ""
	}
	if !requested {
		// Nothing about this host's DNS was asked for in this save: the
		// change is inherited (an administrator changed the server's
		// default) or a retry. Keep the records and say why, instead of
		// refusing a save the requester may have no way to fix.
		u.needDelete, u.needCreate = false, false
		u.keptBack = "Kept the current DNS records: " + problem
		return u, ""
	}
	return u, problem
}

// proxyDNSDeleteOld removes the records the plan replaces. Call it after
// every refusal, just before the row is written. Records that could not be
// removed stay on the row (p.DNSRecordID) when they are still in p's zone,
// and the create is put off to the next save, which retries the delete.
func (s *Server) proxyDNSDeleteOld(u *proxyDNSUpdate, p *models.ProxyHost) string {
	if !u.needDelete || u.old == nil {
		return ""
	}
	old := u.old
	kept, problem := s.dnsDeleteRecords(old.DNSProvider, old.DNSProfileID, old.DNSZoneID, old.DNSZoneName, old.DNSRecordID, s.managedDNSContentOf(old, u.serverID))
	p.DNSRecordID = ""
	if len(kept) > 0 && p.DNSProvider != "" && sameDNSZone(old, p) {
		p.DNSRecordID = strings.Join(kept, ",")
		u.needCreate = false
	}
	return problem
}

// proxyDNSFinish runs after the row is written: it creates the new records
// or stores what the row now holds, records the problem, and logs it in the
// Activity log. It returns the problem ("" when the records are complete).
func (s *Server) proxyDNSFinish(u *proxyDNSUpdate, p *models.ProxyHost, actor, deleteProblem string) string {
	var problem string
	if u.needCreate {
		problem = joinProblems(deleteProblem, s.dnsCreateProxyRecords(u.serverID, p.ID, p, u.owned, nil))
		if deleteProblem != "" {
			_ = models.SetProxyHostDNSRecordProblem(s.DB, p.ID, problem)
		}
	} else {
		managedType, managedTarget := "", ""
		if p.DNSRecordID != "" && u.old != nil {
			managedType, managedTarget = u.old.DNSManagedType, u.old.DNSManagedTarget
		}
		problem = joinProblems(deleteProblem, u.keptBack)
		if err := models.UpdateProxyHostDNSManagedRecord(s.DB, p.ID, p.DNSProvider, p.DNSZoneID, p.DNSZoneName, p.DNSRecordID, managedType, managedTarget, problem); err != nil {
			log.Printf("DNS: store managed-record state for host %d: %v", p.ID, err)
		}
	}
	s.logDNSProblem(u.serverID, actor, fmt.Sprintf("proxy:%d", p.ID), p.Domains, problem)
	return problem
}

// dnsJobMu runs the background DNS jobs (re-point, IP retarget) one at a
// time, and serializedDNSProvider runs every provider call one at a time per
// provider+zone (review round 2): Namecheap rewrites the whole zone on each
// change, so two interleaved writes would lose one.
//
// Review round 3: a fixed set of mutexes picked by a hash of provider+zone,
// not a map that grows with every zone ever seen. Two zones may share a
// mutex; that only serializes them too.
var (
	dnsJobMu     sync.Mutex
	dnsZoneLocks [64]sync.Mutex
)

func lockDNSZone(provider, zoneID string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(provider + "|" + zoneID))
	mu := &dnsZoneLocks[h.Sum32()%uint32(len(dnsZoneLocks))]
	mu.Lock()
	return mu.Unlock
}

type serializedDNSProvider struct{ dns.Provider }

func (p serializedDNSProvider) CreateRecord(zone dns.Zone, fqdn, content, rtype string, ttl int) (*dns.Record, error) {
	defer lockDNSZone(p.ID(), zone.ID)()
	return p.Provider.CreateRecord(zone, fqdn, content, rtype, ttl)
}

func (p serializedDNSProvider) DeleteRecord(zone dns.Zone, recordID string) error {
	defer lockDNSZone(p.ID(), zone.ID)()
	return p.Provider.DeleteRecord(zone, recordID)
}

func (p serializedDNSProvider) FindRecord(zone dns.Zone, fqdn string) ([]dns.Record, error) {
	defer lockDNSZone(p.ID(), zone.ID)()
	return p.Provider.FindRecord(zone, fqdn)
}

// dnsReconcileServerRecords re-points the managed records of the proxy hosts
// on serverID whose record no longer matches what they should have (an
// administrator changed the server's default record type or CNAME target),
// and redoes hosts whose records are incomplete. It is the CNAME counterpart
// of the IP-retarget job, and also runs from "Retry re-point" in Settings →
// DNS.
//
// A host is only touched when its new record can be written. Otherwise its
// current records stay, and the reason is stored on the host and shown in
// Settings → DNS. Every outcome goes to the Activity log.
func (s *Server) dnsReconcileServerRecords(serverID int64, actor string) {
	dnsJobMu.Lock()
	defer dnsJobMu.Unlock()
	hosts, err := models.ListProxyHostsDNSState(s.DB, serverID)
	if err != nil {
		log.Printf("DNS: list managed hosts on server %d for record-type reconcile: %v", serverID, err)
		return
	}
	for i := range hosts {
		h := &hosts[i]
		if h.DNSSkipRecord || h.DNSZoneID == "" {
			continue
		}
		target := fmt.Sprintf("proxy:%d", h.ID)
		desired := s.proxyDNSRecordSpec(h.ServerID, h)
		changed := h.DNSRecordID != "" && dnsRecordSpecChanged(managedDNSRecordSpec(h), desired)
		if !changed && h.DNSRecordProblem == "" {
			continue
		}
		owned := s.ownedDNSRecordsOf(h, h.ServerID)
		// Review round 3: everything this job stores is conditional on the
		// row still holding what the job read, so a concurrent save wins.
		expect := h.DNSState()
		store := func(recordIDs, managedType, managedTarget, problem string) bool {
			ok, err := models.UpdateProxyHostDNSManagedRecordIf(s.DB, h.ID, expect, h.DNSProvider, h.DNSZoneID, h.DNSZoneName, recordIDs, managedType, managedTarget, problem)
			if err != nil {
				log.Printf("DNS: store re-point state for host %d: %v", h.ID, err)
			}
			if !ok {
				s.logDNSProblem(h.ServerID, actor, target, h.Domains, s.dnsJobLostRace(h.DNSProvider, h.DNSProfileID, h.DNSZoneID, h.DNSZoneName, nil))
			}
			return ok
		}
		problem := s.validateProxyDNSRecord(h.ServerID, h)
		if problem == "" && desired.Type == dns.RecordTypeCNAME {
			problem = s.cnameConflictProblem(h, owned)
		}
		if problem != "" {
			problem = "Not re-pointed, the current DNS records stay: " + problem
			if store(h.DNSRecordID, h.DNSManagedType, h.DNSManagedTarget, problem) {
				s.logDNSProblem(h.ServerID, actor, target, h.Domains, problem)
			}
			continue
		}
		if h.DNSRecordID != "" {
			kept, delProblem := s.dnsDeleteRecords(h.DNSProvider, h.DNSProfileID, h.DNSZoneID, h.DNSZoneName, h.DNSRecordID, s.managedDNSContentOf(h, h.ServerID))
			if len(kept) > 0 {
				delProblem = "Not re-pointed: " + delProblem
				if store(strings.Join(kept, ","), h.DNSManagedType, h.DNSManagedTarget, delProblem) {
					s.logDNSProblem(h.ServerID, actor, target, h.Domains, delProblem)
				}
				continue
			}
		}
		if problem := s.dnsCreateProxyRecords(h.ServerID, h.ID, h, owned, &expect); problem != "" {
			s.logDNSProblem(h.ServerID, actor, target, h.Domains, problem)
			continue
		}
		what := desired.Type
		if desired.Type == dns.RecordTypeCNAME {
			what += " → " + desired.Content
		}
		_ = models.LogActivity(s.DB, h.ServerID, actor, "dns_repoint", target, h.Domains+": re-pointed to "+what, true)
		log.Printf("DNS %s: host %d re-pointed to %s", h.DNSProvider, h.ID, what)
	}
}

// runDNSBackground starts a background DNS job. Tests swap it for a
// synchronous call.
var runDNSBackground = func(f func()) { go f() }

// serverDNSDefaultsForm is one server's submitted record defaults (Settings → DNS).
type serverDNSDefaultsForm struct {
	serverID     int64
	recordType   string // "" (A) or "CNAME"
	target       string
	tenantChoice bool
}

// parseServerDNSDefaultsForm reads the per-server record defaults from the
// Settings → DNS form. A server is only touched when its row was on the page
// (the server_dns_defaults_<id> marker), so a partial post never clears one.
// The first invalid value is returned as an error message.
func (s *Server) parseServerDNSDefaultsForm(r *http.Request) ([]serverDNSDefaultsForm, string) {
	servers, err := models.ListCaddyServers(s.DB)
	if err != nil {
		return nil, ""
	}
	var out []serverDNSDefaultsForm
	for _, sr := range servers {
		if _, ok := r.PostForm[fmt.Sprintf("server_dns_defaults_%d", sr.ID)]; !ok {
			continue
		}
		rtype, ok := normalizeDNSRecordType(r.PostFormValue(fmt.Sprintf("server_dns_record_type_%d", sr.ID)))
		if !ok {
			return nil, fmt.Sprintf("%s: unknown DNS record type. Choose A or CNAME.", sr.Name)
		}
		if rtype == dns.RecordTypeA {
			rtype = "" // stored as before issue #179
		}
		target := strings.TrimSpace(r.PostFormValue(fmt.Sprintf("server_dns_cname_target_%d", sr.ID)))
		if target != "" {
			norm, err := dns.ValidateCNAMETarget(target)
			if err != nil {
				return nil, fmt.Sprintf("%s: invalid CNAME target: %v.", sr.Name, err)
			}
			target = norm
		}
		if rtype == dns.RecordTypeCNAME && target == "" {
			return nil, fmt.Sprintf("%s: a CNAME record needs a target host name (for example the name your DDNS client keeps current).", sr.Name)
		}
		v := r.PostFormValue(fmt.Sprintf("server_dns_tenant_record_type_%d", sr.ID))
		out = append(out, serverDNSDefaultsForm{serverID: sr.ID, recordType: rtype, target: target, tenantChoice: v == "on" || v == "1"})
	}
	return out, ""
}

// saveServerDNSDefaults stores the parsed defaults and returns the servers
// whose record type or CNAME target changed — their hosts may need their
// records re-pointed.
func (s *Server) saveServerDNSDefaults(defs []serverDNSDefaultsForm) map[int64]bool {
	changed := map[int64]bool{}
	for _, d := range defs {
		oldType, oldTarget, err := models.SetCaddyServerDNSDefaults(s.DB, d.serverID, d.recordType, d.target, d.tenantChoice)
		if err != nil {
			log.Printf("settings: save DNS record defaults for server %d: %v", d.serverID, err)
			continue
		}
		prevType, _ := normalizeDNSRecordType(oldType)
		if prevType == dns.RecordTypeA {
			prevType = ""
		}
		if prevType != d.recordType || dns.NormalizeHostname(oldTarget) != d.target {
			changed[d.serverID] = true
		}
	}
	return changed
}

// dnsRecordProblemView is one host shown under its server in Settings → DNS.
type dnsRecordProblemView struct {
	ID      int64
	Domains string
	Problem string
}

// dnsRecordProblemsByServer lists, per server, the proxy hosts whose managed
// records are incomplete or were kept back.
func (s *Server) dnsRecordProblemsByServer() map[int64][]dnsRecordProblemView {
	out := map[int64][]dnsRecordProblemView{}
	hosts, err := models.ListProxyHostsDNSState(s.DB, 0)
	if err != nil {
		return out
	}
	for _, h := range hosts {
		if h.DNSRecordProblem != "" {
			out[h.ServerID] = append(out[h.ServerID], dnsRecordProblemView{ID: h.ID, Domains: h.Domains, Problem: h.DNSRecordProblem})
		}
	}
	return out
}

// postDNSRepoint is Settings → DNS "Retry re-point": it reruns the re-point
// job for one server (administrators only; the route sits in the admin
// group).
func (s *Server) postDNSRepoint(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	var serverID int64
	if _, err := fmt.Sscan(strings.TrimSpace(r.FormValue("repoint_server_id")), &serverID); err != nil || serverID <= 0 {
		http.Error(w, "unknown server", http.StatusBadRequest)
		return
	}
	if _, err := models.GetCaddyServer(s.DB, serverID); err != nil {
		http.Error(w, "unknown server", http.StatusBadRequest)
		return
	}
	actor := s.currentUserEmail(r)
	_ = models.LogActivity(s.DB, serverID, actor, "dns_repoint_retry", fmt.Sprintf("server:%d", serverID), "", true)
	runDNSBackground(func() { s.dnsReconcileServerRecords(serverID, actor) })
	http.Redirect(w, r, "/settings/dns?repoint=1", http.StatusSeeOther)
}
