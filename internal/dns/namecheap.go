// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// namecheapProvider talks to the Namecheap XML API at api.namecheap.com.
//
// Gotchas that drove this design:
//
//   - Namecheap's API is not REST. Every call is one endpoint with a
//     Command parameter, and responses are XML with Status="OK"|"ERROR"
//     (always HTTP 200). We POST every call as a form body: Namecheap
//     recommends POST for setHosts with many hosts, and it keeps the API key
//     out of request URLs (issue #277).
//   - There's no per-record CRUD. namecheap.domains.dns.setHosts replaces
//     ALL host records on a domain in a single call. Adding one record
//     means: fetch every existing record, append ours, post the full list
//     back. Removing one works the same way. That round trip must be
//     lossless (issue #277), so fetchHosts keeps every row verbatim
//     (type, name, address, TTL, MXPref) and setHosts echoes it back:
//       * Address is sent byte-for-byte as getHosts returned it: TXT with
//         quotes, CAA "0 issue \"letsencrypt.org\"", URL/URL301/FRAME
//         targets, MX/MXE, ALIAS, NS.
//       * MXPref is sent for MX rows only, with the stored value.
//       * EmailType is NOT sent. Omitting it keeps the zone's current mail
//         mode (verified against the live API by namecheap/go-namecheap-sdk,
//         sandbox and production 2026-10-08), whereas sending a value
//         switches modes and, under any mode other than MX, silently drops
//         MX rows. CaddyUI never writes MX/MXE records, so it never needs
//         to change the mode.
//       * HostId and AssociatedAppTitle are read-only and never sent.
//     getHosts on a domain that isn't using Namecheap's nameservers
//     (IsUsingOurDNS="false") is refused: the list isn't authoritative, so a
//     write would be meaningless at best.
//   - The API requires a "ClientIp" parameter AND requires you to whitelist
//     that same IP in the Namecheap control panel. Mismatch → error.
//   - Zones are addressed as a (SLD, TLD) tuple, not a domain string.
//     We split on the first dot. "example.co.uk" → SLD=example, TLD=co.uk
//     works fine because Namecheap accepts multi-level TLDs.
//   - Record "IDs" aren't exposed usefully — we synthesise
//     "TYPE|NAME|VALUE" as the identifier so DeleteRecord can find the
//     matching row in the fresh record list.
//
// API reference: https://www.namecheap.com/support/api/methods/

const namecheapAPIBase = "https://api.namecheap.com/xml.response"

type namecheapProvider struct {
	apiUser    string
	apiKey     string
	userName   string
	clientIP   string
	endpoint   string // namecheapAPIBase; tests point it at an httptest server
	httpClient *http.Client
}

func init() {
	Register(Descriptor{
		ID:          Namecheap,
		DisplayName: "Namecheap",
		DocsAnchor:  "namecheap",
		CNAME:       true, // issue #179; a CNAME at the apex is refused (ApexCNAME false)
		Credentials: []CredentialField{
			{
				Key:         "nc_api_user",
				Label:       "API User",
				Help:        "Your Namecheap username. Enable API access at ap.www.namecheap.com/settings/tools/apiaccess.",
				Placeholder: "yournamecheapuser",
				Secret:      false,
			},
			{
				Key:         "nc_api_key",
				Label:       "API Key",
				Help:        "Generated on the same API access page. Regenerate if you suspect it leaked.",
				Placeholder: "paste key here",
				Secret:      true,
			},
			{
				Key:         "nc_client_ip",
				Label:       "Whitelisted IP",
				Help:        "The public IP running CaddyUI — must match the IP you whitelisted in Namecheap's API settings.",
				Placeholder: "203.0.113.42",
				Secret:      false,
			},
		},
		Factory: func(creds map[string]string) Provider {
			user := creds["nc_api_user"]
			key := creds["nc_api_key"]
			ip := creds["nc_client_ip"]
			if user == "" || key == "" || ip == "" {
				return nil
			}
			return &namecheapProvider{
				apiUser:    user,
				apiKey:     key,
				userName:   user, // API expects both; they're usually identical
				clientIP:   ip,
				endpoint:   namecheapAPIBase,
				httpClient: &http.Client{Timeout: 20 * time.Second},
			}
		},
	})
}

func (n *namecheapProvider) ID() string          { return Namecheap }
func (n *namecheapProvider) DisplayName() string { return "Namecheap" }

// do POSTs a command to the Namecheap API and returns the raw XML body.
// Every call includes the auth/IP quadruple as form fields; extra keys are
// merged in.
func (n *namecheapProvider) do(command string, extra url.Values) ([]byte, error) {
	q := url.Values{}
	for k, v := range extra {
		q[k] = v
	}
	q.Set("ApiUser", n.apiUser)
	q.Set("ApiKey", n.apiKey)
	q.Set("UserName", n.userName)
	q.Set("ClientIp", n.clientIP)
	q.Set("Command", command)
	endpoint := n.endpoint
	if endpoint == "" {
		endpoint = namecheapAPIBase
	}
	resp, err := n.httpClient.PostForm(endpoint, q)
	if err != nil {
		// url.Error carries only the endpoint URL; credentials are in the body.
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("namecheap: HTTP %d from API", resp.StatusCode)
	}
	return body, nil
}

// ncResponse decodes the envelope and surfaces the first error.
// Namecheap always returns 200 OK even for errors — Status="ERROR" is
// where the real signal is.
type ncResponse struct {
	Status string  `xml:"Status,attr"`
	Errors []ncErr `xml:"Errors>Error"`
	Inner  ncBody  `xml:"CommandResponse"`
}

type ncErr struct {
	Number  string `xml:"Number,attr"`
	Message string `xml:",chardata"`
}

// ncBody holds the result element of every command we use. Go's
// encoding/xml rejects a nested path combined with ",attr"
// ("A>B chain not valid with attr flag"), and it rejects it for the whole
// struct, so one bad tag here broke every Namecheap call (issue #277).
// Attributes of a nested element need their own struct.
type ncBody struct {
	// getList (domains.getList)
	Domains []struct {
		Name      string `xml:"Name,attr"`
		IsExpired string `xml:"IsExpired,attr"`
		IsLocked  string `xml:"IsLocked,attr"`
	} `xml:"DomainGetListResult>Domain"`
	Paging struct {
		TotalItems  int `xml:"TotalItems"`
		CurrentPage int `xml:"CurrentPage"`
		PageSize    int `xml:"PageSize"`
	} `xml:"Paging"`

	// getHosts (domains.dns.getHosts)
	GetHosts *ncGetHostsResult `xml:"DomainDNSGetHostsResult"`

	// setHosts (domains.dns.setHosts)
	SetHosts *ncSetHostsResult `xml:"DomainDNSSetHostsResult"`
}

type ncGetHostsResult struct {
	Domain        string `xml:"Domain,attr"`
	EmailType     string `xml:"EmailType,attr"`
	IsUsingOurDNS string `xml:"IsUsingOurDNS,attr"`
	Hosts         []struct {
		HostID  string `xml:"HostId,attr"`
		Name    string `xml:"Name,attr"`
		Type    string `xml:"Type,attr"`
		Address string `xml:"Address,attr"`
		TTL     string `xml:"TTL,attr"`
		MXPref  string `xml:"MXPref,attr"`
	} `xml:"host"`
}

type ncSetHostsResult struct {
	Domain    string `xml:"Domain,attr"`
	IsSuccess string `xml:"IsSuccess,attr"`
}

func (n *namecheapProvider) parse(body []byte) (*ncResponse, error) {
	var r ncResponse
	if err := xml.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("namecheap: parse response: %w", err)
	}
	if r.Status != "OK" {
		if len(r.Errors) > 0 {
			return &r, fmt.Errorf("namecheap: %s (code %s)", strings.TrimSpace(r.Errors[0].Message), r.Errors[0].Number)
		}
		return &r, fmt.Errorf("namecheap: status %q", r.Status)
	}
	return &r, nil
}

// splitDomain breaks "example.co.uk" → ("example", "co.uk"). Namecheap's
// API expects the SLD/TLD split with the TLD being everything after the
// first dot — it accepts multi-label TLDs as a single string.
func splitDomain(d string) (sld, tld string, ok bool) {
	i := strings.IndexByte(d, '.')
	if i <= 0 || i == len(d)-1 {
		return "", "", false
	}
	return d[:i], d[i+1:], true
}

func (n *namecheapProvider) Ping() (string, error) {
	zones, err := n.ListZones()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("ok (%d domains accessible)", len(zones)), nil
}

// ncMaxPages bounds ListZones paging (100 per page → 5,000 domains).
const ncMaxPages = 50

// ListZones calls namecheap.domains.getList, filtering out expired entries,
// and follows Paging until every domain is read.
func (n *namecheapProvider) ListZones() ([]Zone, error) {
	out := []Zone{}
	seen := 0
	for page := 1; page <= ncMaxPages; page++ {
		q := url.Values{}
		q.Set("PageSize", "100")
		q.Set("Page", strconv.Itoa(page))
		body, err := n.do("namecheap.domains.getList", q)
		if err != nil {
			return nil, err
		}
		r, err := n.parse(body)
		if err != nil {
			return nil, err
		}
		for _, d := range r.Inner.Domains {
			if strings.EqualFold(d.IsExpired, "true") {
				continue
			}
			out = append(out, Zone{ID: d.Name, Name: d.Name})
		}
		seen += len(r.Inner.Domains)
		if len(r.Inner.Domains) == 0 || seen >= r.Inner.Paging.TotalItems {
			break
		}
	}
	return out, nil
}

// fetchHosts returns the current record list for (sld, tld). Used by
// CreateRecord, DeleteRecord and FindRecord. It refuses a domain that is
// not on Namecheap's nameservers.
func (n *namecheapProvider) fetchHosts(sld, tld string) ([]ncHost, error) {
	q := url.Values{}
	q.Set("SLD", sld)
	q.Set("TLD", tld)
	body, err := n.do("namecheap.domains.dns.getHosts", q)
	if err != nil {
		return nil, err
	}
	r, err := n.parse(body)
	if err != nil {
		return nil, err
	}
	g := r.Inner.GetHosts
	if g == nil {
		return nil, fmt.Errorf("namecheap: getHosts for %s.%s returned no DomainDNSGetHostsResult", sld, tld)
	}
	if !strings.EqualFold(g.IsUsingOurDNS, "true") {
		return nil, fmt.Errorf("namecheap: %s.%s does not use Namecheap's nameservers (IsUsingOurDNS=%q); "+
			"manage its records at the DNS host it points to instead", sld, tld, g.IsUsingOurDNS)
	}
	out := make([]ncHost, 0, len(g.Hosts))
	for _, h := range g.Hosts {
		out = append(out, ncHost{
			Name:    h.Name,
			Type:    h.Type,
			Address: h.Address,
			TTL:     h.TTL,
			MXPref:  h.MXPref,
		})
	}
	return out, nil
}

// ncHost is the internal shape for setHosts — Namecheap doesn't want HostId
// back, just the record content.
type ncHost struct {
	Name    string
	Type    string
	Address string
	TTL     string
	MXPref  string
}

// setHostsValues builds the setHosts form for hosts. Every row is echoed
// verbatim; see the type comment for why EmailType is never sent.
func setHostsValues(sld, tld string, hosts []ncHost) url.Values {
	q := url.Values{}
	q.Set("SLD", sld)
	q.Set("TLD", tld)
	for i, h := range hosts {
		idx := strconv.Itoa(i + 1) // Namecheap indexes from 1
		q.Set("HostName"+idx, h.Name)
		q.Set("RecordType"+idx, h.Type)
		q.Set("Address"+idx, h.Address)
		if h.TTL != "" {
			q.Set("TTL"+idx, h.TTL)
		}
		if strings.EqualFold(h.Type, "MX") {
			pref := h.MXPref
			if pref == "" {
				pref = "10"
			}
			q.Set("MXPref"+idx, pref)
		}
	}
	return q
}

// setHosts replaces the entire record set for (sld, tld) with hosts and
// requires IsSuccess="true".
func (n *namecheapProvider) setHosts(sld, tld string, hosts []ncHost) error {
	body, err := n.do("namecheap.domains.dns.setHosts", setHostsValues(sld, tld, hosts))
	if err != nil {
		return err
	}
	r, err := n.parse(body)
	if err != nil {
		return err
	}
	if r.Inner.SetHosts == nil || !strings.EqualFold(r.Inner.SetHosts.IsSuccess, "true") {
		got := "missing"
		if r.Inner.SetHosts != nil {
			got = strconv.Quote(r.Inner.SetHosts.IsSuccess)
		}
		return fmt.Errorf("namecheap: setHosts for %s.%s was not applied (IsSuccess %s)", sld, tld, got)
	}
	return nil
}

// CreateRecord appends a record. We fetch existing hosts, append the new
// one, and re-POST the full list. There's a TOCTOU window here — if two
// callers race on the same domain, one append will clobber the other.
// That's acceptable for our use case: proxy-host creates are
// request-scoped, and the IP-retarget job sequences its work via
// UpdateAllRecords above this layer.
func (n *namecheapProvider) CreateRecord(zone Zone, fqdn, content, rtype string, ttl int) (*Record, error) {
	sld, tld, ok := splitDomain(zone.Name)
	if !ok {
		return nil, fmt.Errorf("namecheap: invalid domain %q", zone.Name)
	}
	if ttl < 60 {
		ttl = 1800
	}
	name := SubdomainOf(fqdn, zone.Name)
	rtype = strings.ToUpper(rtype)
	// Namecheap stores CNAME targets absolute ("home.example.com.") (issue #179).
	content = recordContent(rtype, content, true)

	hosts, err := n.fetchHosts(sld, tld)
	if err != nil {
		return nil, err
	}
	ttlStr := strconv.Itoa(ttl)
	hosts = append(hosts, ncHost{
		Name:    name,
		Type:    rtype,
		Address: content,
		TTL:     ttlStr,
	})
	if err := n.setHosts(sld, tld, hosts); err != nil {
		return nil, err
	}
	return &Record{
		ID:      rtype + "|" + name + "|" + content,
		Name:    fqdn,
		Type:    rtype,
		Content: content,
		TTL:     ttl,
	}, nil
}

// DeleteRecord parses the synthetic "TYPE|NAME|VALUE" ID, fetches the
// current host list, drops the first row matching all three fields, and
// POSTs back. If nothing matches we silently succeed — the record was
// already gone.
func (n *namecheapProvider) DeleteRecord(zone Zone, recordID string) error {
	sld, tld, ok := splitDomain(zone.Name)
	if !ok {
		return fmt.Errorf("namecheap: invalid domain %q", zone.Name)
	}
	parts := strings.SplitN(recordID, "|", 3)
	if len(parts) != 3 {
		return fmt.Errorf("namecheap: invalid record id %q (expected TYPE|NAME|VALUE)", recordID)
	}
	wantType, wantName, wantAddr := parts[0], parts[1], parts[2]

	hosts, err := n.fetchHosts(sld, tld)
	if err != nil {
		return err
	}
	out := make([]ncHost, 0, len(hosts))
	dropped := false
	for _, h := range hosts {
		if !dropped &&
			strings.EqualFold(h.Type, wantType) &&
			strings.EqualFold(h.Name, wantName) &&
			namecheapAddrEqual(h.Address, wantAddr) {
			dropped = true
			continue
		}
		out = append(out, h)
	}
	if !dropped {
		return nil // already gone
	}
	return n.setHosts(sld, tld, out)
}

// FindRecord returns every record on (sld, tld) whose short name matches
// the subdomain derived from fqdn. Namecheap's getHosts has no server-side
// filter, so we fetch the whole set and compare client-side — same cost as
// CreateRecord/DeleteRecord, which already do a full fetch every call.
func (n *namecheapProvider) FindRecord(zone Zone, fqdn string) ([]Record, error) {
	sld, tld, ok := splitDomain(zone.Name)
	if !ok {
		return nil, fmt.Errorf("namecheap: invalid domain %q", zone.Name)
	}
	hosts, err := n.fetchHosts(sld, tld)
	if err != nil {
		return nil, err
	}
	want := SubdomainOf(fqdn, zone.Name)
	// SubdomainOf returns "@" for apex, but Namecheap's getHosts reports the
	// apex row as Name="@" too, so the comparison works unchanged.
	out := []Record{}
	for _, h := range hosts {
		if !strings.EqualFold(h.Name, want) {
			continue
		}
		ttl, _ := strconv.Atoi(h.TTL)
		out = append(out, Record{
			// Same synthetic ID scheme CreateRecord emits — DeleteRecord can
			// consume it straight back for the "override" path.
			ID:      h.Type + "|" + h.Name + "|" + h.Address,
			Name:    fqdn,
			Type:    h.Type,
			Content: h.Address,
			TTL:     ttl,
		})
	}
	return out, nil
}

// namecheapAddrEqual compares two record addresses the way Namecheap stores
// them: case-insensitively and ignoring one trailing dot, so a CNAME created
// as "home.example.com." is still found by its record ID (issue #179). An
// IPv4/IPv6 address never ends in a dot, so A records match exactly as before.
func namecheapAddrEqual(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(a), "."), strings.TrimSuffix(strings.TrimSpace(b), "."))
}
