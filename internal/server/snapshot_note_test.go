package server

import (
	"fmt"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestSnapshotDisplayNote(t *testing.T) {
	const note = "auto: before sync — 17 proxies, 3 redirects, 18 passthrough, 1 certs"
	for _, tc := range []struct{ lang, source, note, want string }{
		{"en", "auto", "auto: before Prometheus metrics sync", "auto: before Prometheus metrics sync"},
		{"en", "auto", note, note},
		{"fr", "auto", fmt.Sprintf(snapshotSyncFormat, 17, 3, 18, 1), "Avant synchronisation — hôtes proxy : 17, redirections : 3, routes en passthrough : 18, certificats : 1"},
		{"fr", "auto", fmt.Sprintf(snapshotRestoreFormat, 12), "Avant restauration de l’instantané n° 12"},
		{"fr", "manual", note, note},
		{"fr", "auto", "custom note", "custom note"},
		{"en", "auto", "auto: before restoring snapshot #12", "auto: before restoring snapshot #12"},
	} {
		if got := snapshotDisplayNote(tc.lang, models.ConfigSnapshot{Source: tc.source, Note: tc.note}); got != tc.want {
			t.Errorf("snapshotDisplayNote(%q, %q, %q) = %q, want %q", tc.lang, tc.source, tc.note, got, tc.want)
		}
	}
}
