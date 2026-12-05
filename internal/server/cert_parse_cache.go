// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1023: the dashboard used to read and parse every custom certificate on
// each load, twice (expiry, then the P-256 CA check). The result of parsing
// a PEM chain depends only on its bytes, so it is cached by fingerprint:
//   - stored PEM: SHA-256 of the PEM text;
//   - certificate file: the confined path plus the file's size and mtime
//     (a stat, no read), so a renewed file is parsed again.
//
// The cache is process-wide and holds only derived, non-secret data (an
// expiry and CA names). It is cleared when it grows past
// chainParseCacheMax entries, which bounds memory without bookkeeping.

const chainParseCacheMax = 2048

type chainParseResult struct {
	ok       bool // the PEM held at least one certificate
	notAfter time.Time
	hasLeaf  bool
	p256CAs  []string
}

var (
	chainParseMu     sync.Mutex
	chainParseCache  = map[string]chainParseResult{}
	chainParseMisses int // PEMs read and parsed; for tests
)

// customCertificateFingerprint returns the cache key for c, or "" when the
// certificate cannot be read (no source, path outside the roots, missing
// file).
func customCertificateFingerprint(c models.Certificate, roots []string) string {
	switch c.Source {
	case models.CertSourcePEM:
		sum := sha256.Sum256([]byte(c.CertPEM))
		return "pem:" + hex.EncodeToString(sum[:])
	case models.CertSourcePath:
		clean, err := confinedReadPath(c.CertPath, roots)
		if err != nil {
			return ""
		}
		fi, err := os.Stat(clean)
		if err != nil || !fi.Mode().IsRegular() {
			return ""
		}
		return "path:" + clean + "\x00" + strconv.FormatInt(fi.Size(), 10) + "\x00" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
	}
	return ""
}

// parsedCustomCertificate returns the parsed leaf expiry and P-256 CA names
// of c's readable PEM, from the cache when the fingerprint is unchanged.
// ok=false when there is nothing readable to parse.
func parsedCustomCertificate(c models.Certificate, roots []string) chainParseResult {
	key := customCertificateFingerprint(c, roots)
	if key == "" {
		return chainParseResult{}
	}
	chainParseMu.Lock()
	res, hit := chainParseCache[key]
	chainParseMu.Unlock()
	if hit {
		return res
	}
	pemData, err := customCertificatePEM(c, roots)
	if err != nil {
		return chainParseResult{}
	}
	if chain := parsePEMChain(pemData); len(chain) > 0 {
		res.ok = true
		res.p256CAs = p256CAsInChain(chain)
	}
	if leaf := parsePEMLeaf(pemData); leaf != nil {
		res.hasLeaf = true
		res.notAfter = leaf.NotAfter
	}
	chainParseMu.Lock()
	chainParseMisses++
	if len(chainParseCache) >= chainParseCacheMax {
		chainParseCache = map[string]chainParseResult{}
	}
	chainParseCache[key] = res
	chainParseMu.Unlock()
	return res
}
