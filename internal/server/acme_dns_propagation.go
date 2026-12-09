// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #278: Caddy's ACME DNS-01 propagation wait.
//
// Caddy's acme issuer accepts challenges.dns.propagation_delay (how long to
// wait before the first TXT-record propagation check; default 0) and
// propagation_timeout (how long to keep checking; default 2m, -1 skips the
// check entirely). Slow providers such as Namecheap need more than the 2m
// default, so CaddyUI exposes both:
//
//   - globally on Settings → DNS, next to the ACME DNS-01 resolvers (#116);
//   - per DNS provider on that provider's card, overriding the global value
//     field by field, so one slow provider doesn't slow every zone.
//
// Blank everywhere means "Caddy default": no key is written into the
// generated policy, so existing installs produce byte-identical JSON.
// Settings → DNS is behind requireAdmin, so only administrators can set
// these; nothing on a host form or import path carries them.
const (
	settingACMEDNSPropagationDelay   = "acme_dns_propagation_delay"
	settingACMEDNSPropagationTimeout = "acme_dns_propagation_timeout"

	// Bounds. A delay longer than 30 minutes or a timeout longer than an
	// hour holds a certificate order open far beyond anything a working
	// provider needs and is almost certainly a typo (e.g. "10h" for "10m").
	acmeDNSPropagationDelayMax   = 30 * time.Minute
	acmeDNSPropagationTimeoutMin = 10 * time.Second
	acmeDNSPropagationTimeoutMax = time.Hour
)

// acmeDNSPropagationDelayKey / TimeoutKey are the per-provider override
// settings keys, e.g. "namecheap_acme_dns_propagation_timeout". Also the
// form field names on the provider's card.
func acmeDNSPropagationDelayKey(providerID string) string {
	return strings.ToLower(strings.TrimSpace(providerID)) + "_" + settingACMEDNSPropagationDelay
}

func acmeDNSPropagationTimeoutKey(providerID string) string {
	return strings.ToLower(strings.TrimSpace(providerID)) + "_" + settingACMEDNSPropagationTimeout
}

// parseACMEDNSPropagationDelay validates a propagation_delay value. ""
// means "not set". The trimmed input is stored as typed; Go duration syntax
// is a subset of what Caddy's JSON duration strings accept.
func parseACMEDNSPropagationDelay(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	d, err := parseACMEDNSDuration(raw)
	if err != nil || d < 0 || d > acmeDNSPropagationDelayMax {
		return "", fmt.Errorf("DNS-01 propagation delay %q is not valid: use a duration from 0s to 30m, such as 30s or 1m, or leave it blank for Caddy's default (0)", raw)
	}
	return raw, nil
}

// parseACMEDNSPropagationTimeout validates a propagation_timeout value. ""
// means "not set"; "-1" means "skip Caddy's propagation check".
func parseACMEDNSPropagationTimeout(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if raw == "-1" {
		return "-1", nil
	}
	d, err := parseACMEDNSDuration(raw)
	if err != nil || d < acmeDNSPropagationTimeoutMin || d > acmeDNSPropagationTimeoutMax {
		return "", fmt.Errorf("DNS-01 propagation timeout %q is not valid: use a duration from 10s to 1h, such as 5m or 10m, or -1 to skip Caddy's propagation check, or leave it blank for Caddy's default (2m)", raw)
	}
	return raw, nil
}

// parseACMEDNSDuration accepts Go duration syntax (what Caddy's JSON
// duration strings use). A bare number is refused: in Caddy JSON it would
// mean nanoseconds, which is never what an admin typing "60" means.
func parseACMEDNSDuration(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	return d, nil
}

// acmeDNSPropagationJSON turns a stored value into what Caddy's JSON
// expects: a duration string, or the number -1 for "skip the check"
// (certmagic compares PropagationTimeout == -1, i.e. -1ns exactly).
func acmeDNSPropagationJSON(stored string) any {
	if stored == "-1" {
		return -1
	}
	return stored
}

// acmeDNSPropagation returns the effective delay and timeout for a provider:
// the provider's own value where set, else the global value, else "".
// Values are re-validated on read so a row edited by hand in the database
// can never reach Caddy in a form it would reject.
func (s *Server) acmeDNSPropagation(providerID string) (delay, timeout string) {
	pick := func(perProvider, global string, parse func(string) (string, error)) string {
		for _, key := range []string{perProvider, global} {
			raw, _ := models.GetSetting(s.DB, key)
			if v, err := parse(raw); err == nil && v != "" {
				return v
			}
		}
		return ""
	}
	delay = pick(acmeDNSPropagationDelayKey(providerID), settingACMEDNSPropagationDelay, parseACMEDNSPropagationDelay)
	timeout = pick(acmeDNSPropagationTimeoutKey(providerID), settingACMEDNSPropagationTimeout, parseACMEDNSPropagationTimeout)
	return delay, timeout
}

// applyACMEDNSPropagation adds the effective propagation settings for a
// provider to a challenges.dns object. Nothing is added when unset.
func (s *Server) applyACMEDNSPropagation(dnsChallenge map[string]any, providerID string) {
	delay, timeout := s.acmeDNSPropagation(providerID)
	if delay != "" {
		dnsChallenge["propagation_delay"] = acmeDNSPropagationJSON(delay)
	}
	if timeout != "" {
		dnsChallenge["propagation_timeout"] = acmeDNSPropagationJSON(timeout)
	}
}

// collectACMEDNSPropagationForm validates the global and per-provider
// propagation fields of a Settings → DNS post into kv. Only fields that were
// actually posted are written, so a form or API client that predates #278
// leaves the stored values alone. The first invalid value refuses the save.
func collectACMEDNSPropagationForm(form map[string][]string, kv map[string]string) error {
	type field struct {
		key   string
		label string
		parse func(string) (string, error)
	}
	fields := []field{
		{settingACMEDNSPropagationDelay, "", parseACMEDNSPropagationDelay},
		{settingACMEDNSPropagationTimeout, "", parseACMEDNSPropagationTimeout},
	}
	for _, d := range dns.Descriptors() {
		fields = append(fields,
			field{acmeDNSPropagationDelayKey(d.ID), d.DisplayName, parseACMEDNSPropagationDelay},
			field{acmeDNSPropagationTimeoutKey(d.ID), d.DisplayName, parseACMEDNSPropagationTimeout})
	}
	for _, f := range fields {
		values, posted := form[f.key]
		if !posted {
			continue
		}
		raw := ""
		if len(values) > 0 {
			raw = values[0]
		}
		v, err := f.parse(raw)
		if err != nil {
			if f.label != "" {
				return fmt.Errorf("%s: %w", f.label, err)
			}
			return err
		}
		kv[f.key] = v
	}
	return nil
}
