// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"sort"
	"strconv"
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1013: Chrome distrusts certificate chains with an ECDSA P-256 CA key
// from 15 March 2027 (https://blog.google/security/keeping-https-connections-safe-in-chrome/).
// Leaf P-256 keys stay allowed, so only the certificates after the leaf —
// the intermediates and any root a server sends — are checked.

// p256CAWarning is the one wording used on every page that flags a chain.
const p256CAWarning = "P-256 CA in chain: Chrome stops trusting it from 15 Mar 2027 — get a certificate from a CA with a P-384 or RSA chain"

// isP256Key reports whether c carries an ECDSA key on the P-256 curve.
func isP256Key(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k != nil && k.Curve == elliptic.P256()
}

// p256CAsInChain returns a display name for every CA certificate in chain
// (every element after the leaf at index 0) whose key is ECDSA P-256. The
// leaf itself is never flagged, whatever its key. nil when the chain is fine
// or has only a leaf.
func p256CAsInChain(chain []*x509.Certificate) []string {
	var out []string
	seen := map[string]bool{}
	for i, c := range chain {
		if i == 0 || c == nil || !isP256Key(c) {
			continue
		}
		name := certificateDisplayName(c)
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func certificateDisplayName(c *x509.Certificate) string {
	if cn := strings.TrimSpace(c.Subject.CommonName); cn != "" {
		return cn
	}
	return c.Subject.String()
}

// parsePEMChain decodes every CERTIFICATE block in pemData, in order. Blocks
// that do not parse are skipped; other block types are ignored.
func parsePEMChain(pemData string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(pemData)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// customCertificateP256CAs is the P-256 CA check for one custom
// certificate: the PEM chain CaddyUI can read, else the chain the node
// served in the last probe.
func (s *Server) customCertificateP256CAs(c models.Certificate, roots []string) []string {
	if pemData, err := customCertificatePEM(c, roots); err == nil {
		if chain := parsePEMChain(pemData); len(chain) > 0 {
			return p256CAsInChain(chain)
		}
	}
	if p := s.certificateProbeFor(c.ID); p.HasCertificate() {
		return p.P256CAs
	}
	return nil
}

// p256CAHosts lists the host names (sorted, de-duplicated) of the custom
// certificates whose chain has a P-256 CA, for the dashboard
// recommendation.
func (s *Server) p256CAHosts(certs []models.Certificate) []string {
	roots := s.certificateReadRoots()
	seen := map[string]bool{}
	var out []string
	for _, c := range certs {
		if !isCustomCertificate(c) || len(s.customCertificateP256CAs(c, roots)) == 0 {
			continue
		}
		names := c.DomainList()
		if len(names) == 0 {
			names = []string{c.Name}
		}
		for _, n := range names {
			if n = strings.TrimSpace(n); n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// summarizeNames joins up to max names and says how many more there are.
func summarizeNames(names []string, max int) string {
	if len(names) <= max {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:max], ", ") + " and " + strconv.Itoa(len(names)-max) + " more"
}
