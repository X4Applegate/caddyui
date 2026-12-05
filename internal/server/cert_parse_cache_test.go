// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

func chainParseMissCount() int {
	chainParseMu.Lock()
	defer chainParseMu.Unlock()
	return chainParseMisses
}

// T-1023: the dashboard parses a custom certificate once per fingerprint;
// a changed PEM or a renewed file is parsed again.
func TestParsedCustomCertificateCachesByFingerprint(t *testing.T) {
	p256 := chainOf(t, "p384", "p256", "p384", "a.example.test")
	good := chainOf(t, "p256", "p384", "p384", "a.example.test")

	c := models.Certificate{ID: 1, Source: models.CertSourcePEM, CertPEM: chainPEM(p256)}
	before := chainParseMissCount()
	r1 := parsedCustomCertificate(c, nil)
	r2 := parsedCustomCertificate(c, nil)
	if !r1.ok || len(r1.p256CAs) == 0 || len(r2.p256CAs) == 0 || !r1.hasLeaf {
		t.Fatalf("P-256 CA not flagged: %+v", r1)
	}
	if got := chainParseMissCount() - before; got != 1 {
		t.Fatalf("stored PEM parsed %d times, want 1", got)
	}
	c.CertPEM = chainPEM(good)
	if r := parsedCustomCertificate(c, nil); !r.ok || len(r.p256CAs) != 0 {
		t.Fatalf("changed PEM served from cache: %+v", r)
	}

	// File source: keyed on path + size + mtime.
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(path, []byte(chainPEM(p256)), 0o600); err != nil {
		t.Fatal(err)
	}
	fc := models.Certificate{ID: 2, Source: models.CertSourcePath, CertPath: path}
	roots := []string{dir}
	before = chainParseMissCount()
	if r := parsedCustomCertificate(fc, roots); len(r.p256CAs) == 0 {
		t.Fatalf("file chain not flagged: %+v", r)
	}
	parsedCustomCertificate(fc, roots)
	if got := chainParseMissCount() - before; got != 1 {
		t.Fatalf("file parsed %d times, want 1", got)
	}
	// Same bytes, new mtime (a renewal that wrote identical size): re-read.
	touched := time.Now().Add(-time.Hour)
	_ = os.Chtimes(path, touched, touched)
	before = chainParseMissCount()
	parsedCustomCertificate(fc, roots)
	if got := chainParseMissCount() - before; got != 1 {
		t.Fatalf("mtime change not noticed: parsed %d times", got)
	}
	// Renewal: new content and mtime → parsed again, new answer.
	if err := os.WriteFile(path, []byte(chainPEM(good)), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(path, future, future)
	if r := parsedCustomCertificate(fc, roots); !r.ok || len(r.p256CAs) != 0 {
		t.Fatalf("renewed file served from cache: %+v", r)
	}
	// Outside the read roots: nothing, and no read.
	if r := parsedCustomCertificate(fc, []string{t.TempDir()}); r.ok {
		t.Fatalf("path outside roots parsed: %+v", r)
	}
}

// T-1023: a database backup keeps the key type setting, the "used" flag and
// the per-server ownership marker (backups are a VACUUM INTO of the whole
// database, so a restore brings them all back).
func TestBackupKeepsCertificateKeyTypeSettings(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "caddyui.db")
	conn, err := appdb.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	s := &Server{DB: conn, DBPath: dbPath}
	want := map[string]string{
		settingCertificateKeyType:       "p384",
		settingCertificateKeyTypeUsed:   "1",
		certificateKeyTypeWrittenKey(7): "p384",
	}
	for k, v := range want {
		if err := models.SetSetting(conn, k, v); err != nil {
			t.Fatal(err)
		}
	}
	out, err := s.runScheduledBackupOnce(filepath.Join(t.TempDir(), "b"), 1)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := sql.Open("sqlite", out)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for k, v := range want {
		if got, _ := models.GetSetting(restored, k); got != v {
			t.Fatalf("backup %s = %q, want %q", k, got, v)
		}
	}
	if s2 := (&Server{DB: restored}); s2.certificateKeyTypeWritten(7) != "p384" || s2.certificateKeyType() != "p384" {
		t.Fatal("restored server does not see the key type settings")
	}
}

// T-1023: the ownership marker is stored per server and cleared on revert.
func TestRecordCertificateKeyTypeWritten(t *testing.T) {
	s := newProbeTestServer(t, "127.0.0.1:1")
	s.recordCertificateKeyTypeWritten(1, "p384")
	if s.certificateKeyTypeWritten(1) != "p384" || s.certificateKeyTypeWritten(2) != "" {
		t.Fatal("marker not per server")
	}
	s.recordCertificateKeyTypeWritten(1, "")
	if raw, _ := models.GetSetting(s.DB, certificateKeyTypeWrittenKey(1)); raw != "" {
		t.Fatalf("marker not cleared: %q", raw)
	}
}
