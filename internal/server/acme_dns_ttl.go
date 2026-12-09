// SPDX-License-Identifier: Apache-2.0

package server

import "github.com/X4Applegate/caddyui/internal/dns"

// namecheapACMEChallengeTTL is the TTL Caddy gives the temporary
// _acme-challenge TXT record on Namecheap (T-1238, follow-up from #277).
//
// libdns/namecheap v1.0.0 deletes a record only when name, type, address AND
// TTL all match what getHosts returns. With challenges.dns.ttl unset Caddy
// asks for TTL 0, the library sends no TTL, Namecheap stores its 1800 s
// default, and the cleanup never matches: the TXT record stays forever.
// 60 s is Namecheap's minimum (the API accepts 60..60000), so it is stored
// verbatim and the cleanup finds it.
const namecheapACMEChallengeTTL = "60s"

// applyACMEDNSChallengeTTL sets challenges.dns.ttl where the provider needs
// one for Caddy to clean up its challenge record. Other providers are left
// untouched, and a ttl already present is never overwritten.
func applyACMEDNSChallengeTTL(dnsChallenge map[string]any, providerID string) {
	if providerID != dns.Namecheap {
		return
	}
	if _, set := dnsChallenge["ttl"]; set {
		return
	}
	dnsChallenge["ttl"] = namecheapACMEChallengeTTL
}
