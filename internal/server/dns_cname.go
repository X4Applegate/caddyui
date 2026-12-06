// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"

	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #179: managed CNAME records for proxy hosts.
//
// A Caddy server has a default record type for the proxy hosts on it — A
// (the default, a record at the server's public IP, exactly as before) or
// CNAME (a record pointing at a host name an external DDNS client keeps
// current) — plus that CNAME target, both set by an administrator under
// Settings → DNS. A proxy host may override the type, and an administrator
// may override the target for one host. Non-admin accounts never choose a
// target: the records live in the administrator's zone, so a tenant pointing
// a name at an arbitrary host is exactly what must not happen. They may pick
// A or CNAME for their own hosts only when the administrator allows it for
// that server, and every rule is enforced here, server-side.
//
// Ownership follows the existing managed-record rules: CaddyUI deletes only
// the record IDs it stored for the row, and it never deletes or overwrites a
// record it did not create. Because DNS forbids a CNAME next to any other
// record of the same name, a CNAME is only written once a lookup shows the
// name holds nothing but CaddyUI's own records; otherwise the save is refused
// (interactive) or the host is left as it was (background reconcile).

// dnsRecordSpec is what a proxy host's managed records should hold.
type dnsRecordSpec struct {
	Type    string // dns.RecordTypeA or dns.RecordTypeCNAME
	Content string // A: the server's public IP ("" if unset); CNAME: target host name ("" if unset)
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

// proxyDNSRecordSpec resolves the record a proxy host on serverID should
// have: the host's override when set, else the server's default.
func (s *Server) proxyDNSRecordSpec(serverID int64, p *models.ProxyHost) dnsRecordSpec {
	defType, defTarget, _ := s.serverDNSDefaults(serverID)
	rtype := defType
	if t, ok := normalizeDNSRecordType(p.DNSRecordType); ok && t != "" {
		rtype = t
	}
	if rtype == dns.RecordTypeCNAME {
		target := dns.NormalizeHostname(p.DNSCNAMETarget)
		if target == "" {
			target = defTarget
		}
		return dnsRecordSpec{Type: dns.RecordTypeCNAME, Content: target}
	}
	return dnsRecordSpec{Type: dns.RecordTypeA, Content: strings.TrimSpace(s.serverIPFor(serverID))}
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
// It returns a form error for a malformed value.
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

// validateProxyDNSRecord is the proxy-host save check for the record CaddyUI
// is about to manage. For an A record it is the pre-#179 check (the server
// needs a public IP). For a CNAME the server IP is not needed; instead the
// provider must support CNAME records, a valid target must be set, the
// target must not be one of the host's own names (a loop), and no name may
// be the zone apex unless the provider flattens apex CNAMEs (Cloudflare).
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
			return fmt.Sprintf("%q is the apex of the zone %q, and %s can't hold a CNAME there (DNS reserves the apex for the zone's own SOA and NS records; Cloudflare is the one provider CaddyUI supports that flattens an apex CNAME). Set this host's DNS record type to A, or turn off “Create public DNS records” and manage the apex record yourself.", name, dns.NormalizeHostname(zoneName), providerName)
		}
	}
	return ""
}

// tenantCNAMETargetProblem refuses a non-admin account a managed record at
// a name some Caddy server uses as its CNAME target. That name is the one
// the administrator's DDNS client keeps current; a tenant's record there (an
// A next to the DDNS one, or a CNAME) would hijack or split every host that
// points at it. Administrators are not limited: managing that record with
// CaddyUI is their call.
func (s *Server) tenantCNAMETargetProblem(cu *models.User, p *models.ProxyHost) string {
	if isDNSRecordAdmin(cu) || p.DNSProvider == "" || p.DNSZoneID == "" || p.DNSSkipRecord {
		return ""
	}
	targets := map[string]bool{}
	if t := dns.NormalizeHostname(p.DNSCNAMETarget); t != "" {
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
	for _, d := range p.DomainList() {
		if name := dns.NormalizeHostname(d); targets[name] {
			return fmt.Sprintf("Not allowed for a non-admin account: %q is a CNAME target other hosts point at, so its DNS record is managed by an administrator. Turn off “Create public DNS records” for this host, or ask an administrator.", name)
		}
	}
	return ""
}

// ownedDNSRecords describes the records a row created, so a lookup at one of
// its names can tell CaddyUI's own records from anyone else's. Provider IDs
// are compared first; type plus content is the fallback for providers whose
// lookup IDs are not byte-identical to the ones create returned (Route 53's
// encoded record sets, Namecheap's TYPE|NAME|VALUE after normalisation).
type ownedDNSRecords struct {
	ids     map[string]bool
	names   map[string]bool
	rtype   string
	content string
}

// ownedDNSRecordsOf returns old's managed records, or nil when it has none.
// serverID resolves the address an A record holds.
func (s *Server) ownedDNSRecordsOf(old *models.ProxyHost, serverID int64) *ownedDNSRecords {
	if old == nil || old.DNSRecordID == "" {
		return nil
	}
	o := &ownedDNSRecords{ids: map[string]bool{}, names: map[string]bool{}}
	for _, id := range splitDNSRecordIDs(old.DNSRecordID) {
		o.ids[id] = true
	}
	for _, d := range old.DomainList() {
		o.names[dns.NormalizeHostname(d)] = true
	}
	applied := managedDNSRecordSpec(old)
	o.rtype = applied.Type
	if applied.Type == dns.RecordTypeCNAME {
		o.content = applied.Content
	} else {
		o.content = strings.TrimSpace(s.serverIPFor(serverID))
	}
	return o
}

func (o *ownedDNSRecords) owns(fqdn string, rec dns.Record) bool {
	if o == nil || !o.names[dns.NormalizeHostname(fqdn)] {
		return false
	}
	if rec.ID != "" && o.ids[rec.ID] {
		return true
	}
	return o.content != "" && strings.EqualFold(strings.TrimSpace(rec.Type), o.rtype) &&
		dns.NormalizeHostname(rec.Content) == dns.NormalizeHostname(o.content)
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

// cnameConflictProblem looks up every name of p before a CNAME is written
// and returns a form error when one already holds a record CaddyUI did not
// create, or when the lookup fails. "" means every name is clear.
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
			return fmt.Sprintf("%s already has %s that CaddyUI did not create. A CNAME can't share its name with any other record, and CaddyUI never deletes or overwrites records it did not create. Remove them in your DNS provider's console and save again, or set this host's DNS record type to A.", fqdn, describeRecordTypes(foreign))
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

// dnsCreateProxyRecords writes the managed records for every name of p as
// its record spec says, and stores the record IDs together with what they
// hold. A records go through the pre-#179 path unchanged. For a CNAME each
// name is looked up first, and a name holding a record CaddyUI did not
// create is skipped (logged): the save-time check already refused that case,
// this is the last line for races and background reconciles. owned names
// the records this row held a moment ago, so a lookup that still lists them
// is not mistaken for someone else's.
func (s *Server) dnsCreateProxyRecords(serverID, hostID int64, p *models.ProxyHost, owned *ownedDNSRecords) {
	spec := s.proxyDNSRecordSpec(serverID, p)
	if spec.Type != dns.RecordTypeCNAME {
		domains := p.DomainList()
		var ids []string
		var zname string
		for _, fqdn := range domains {
			recID, zn := s.dnsCreateRecordForFQDN(serverID, p.DNSProvider, p.DNSProfileID, p.DNSZoneID, p.DNSZoneName, fqdn)
			if recID == "" {
				continue
			}
			ids = append(ids, recID)
			if zname == "" {
				zname = zn
			}
		}
		if len(ids) == 0 {
			return
		}
		if err := models.UpdateProxyHostDNSManagedRecord(s.DB, hostID, p.DNSProvider, p.DNSZoneID, zname, strings.Join(ids, ","), dns.RecordTypeA, ""); err != nil {
			log.Printf("DNS %s: store record IDs for host %d: %v", p.DNSProvider, hostID, err)
		}
		return
	}

	if p.DNSProvider == "" || p.DNSZoneID == "" {
		return
	}
	if problem := s.validateProxyDNSRecord(serverID, p); problem != "" {
		log.Printf("DNS %s: not creating CNAME records for host %d: %s", p.DNSProvider, hostID, problem)
		return
	}
	client := s.dnsClientFor(p.DNSProvider, p.DNSProfileID)
	if client == nil {
		return
	}
	zone := dns.Zone{ID: p.DNSZoneID, Name: p.DNSZoneName}
	if zone.Name == "" {
		zone.Name = zone.ID
	}
	if !s.zoneAllowedFor(p.DNSProvider, p.DNSProfileID, zone.Name) {
		log.Printf("DNS %s: zone %q not in allow-list — skipping CNAME creation for host %d", p.DNSProvider, zone.Name, hostID)
		return
	}
	var ids []string
	for _, d := range p.DomainList() {
		fqdn := dns.NormalizeHostname(d)
		foreign, err := foreignDNSRecordsAt(client, zone, fqdn, owned)
		if err != nil {
			log.Printf("DNS %s: look up %s before writing a CNAME: %v — skipped", p.DNSProvider, fqdn, err)
			continue
		}
		if len(foreign) > 0 {
			log.Printf("DNS %s: %s holds %s CaddyUI did not create — not writing a CNAME there", p.DNSProvider, fqdn, describeRecordTypes(foreign))
			continue
		}
		rec, err := client.CreateRecord(zone, fqdn, spec.Content, dns.RecordTypeCNAME, 0)
		if err != nil {
			log.Printf("DNS %s: create CNAME %s → %s: %v", p.DNSProvider, fqdn, spec.Content, err)
			continue
		}
		ids = append(ids, rec.ID)
	}
	if len(ids) == 0 {
		return
	}
	if err := models.UpdateProxyHostDNSManagedRecord(s.DB, hostID, p.DNSProvider, p.DNSZoneID, zone.Name, strings.Join(ids, ","), dns.RecordTypeCNAME, spec.Content); err != nil {
		log.Printf("DNS %s: store record IDs for host %d: %v", p.DNSProvider, hostID, err)
	}
}

// dnsReconcileServerRecords re-points the managed records of the proxy hosts
// on serverID whose record no longer matches what they should have — run
// when an administrator changes that server's default record type or CNAME
// target, the CNAME counterpart of the IP-retarget job. A host is only
// touched when its new record can be written: an invalid spec, a missing
// public IP for A, or a name holding someone else's record leaves its
// current records in place (logged).
func (s *Server) dnsReconcileServerRecords(serverID int64) {
	hosts, err := models.ListProxyHostsWithDNSRecords(s.DB, serverID)
	if err != nil {
		log.Printf("DNS: list managed hosts on server %d for record-type reconcile: %v", serverID, err)
		return
	}
	for i := range hosts {
		h := &hosts[i]
		if h.DNSSkipRecord || h.DNSZoneID == "" {
			continue
		}
		desired := s.proxyDNSRecordSpec(h.ServerID, h)
		if !dnsRecordSpecChanged(managedDNSRecordSpec(h), desired) {
			continue
		}
		if problem := s.validateProxyDNSRecord(h.ServerID, h); problem != "" {
			log.Printf("DNS %s: host %d keeps its current records: %s", h.DNSProvider, h.ID, problem)
			continue
		}
		owned := s.ownedDNSRecordsOf(h, h.ServerID)
		if desired.Type == dns.RecordTypeCNAME {
			if problem := s.cnameConflictProblem(h, owned); problem != "" {
				log.Printf("DNS %s: host %d keeps its current records: %s", h.DNSProvider, h.ID, problem)
				continue
			}
		}
		s.dnsDeleteRecord(h.DNSProvider, h.DNSProfileID, h.DNSZoneID, h.DNSZoneName, h.DNSRecordID)
		if err := models.UpdateProxyHostDNSManagedRecord(s.DB, h.ID, h.DNSProvider, h.DNSZoneID, h.DNSZoneName, "", "", ""); err != nil {
			log.Printf("DNS %s: clear record IDs for host %d: %v", h.DNSProvider, h.ID, err)
			continue
		}
		s.dnsCreateProxyRecords(h.ServerID, h.ID, h, owned)
		log.Printf("DNS %s: host %d re-pointed to %s %s", h.DNSProvider, h.ID, desired.Type, desired.Content)
	}
}

// runDNSBackground starts a background DNS job. Tests swap it for a
// synchronous call.
var runDNSBackground = func(f func()) { go f() }

// serverDNSDefaults is one server's submitted record defaults (Settings → DNS).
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
