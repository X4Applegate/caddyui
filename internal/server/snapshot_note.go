package server

import (
	"regexp"

	"github.com/X4Applegate/caddyui/internal/models"
)

const (
	snapshotSyncFormat    = "auto: before sync — %d proxies, %d redirects, %d passthrough, %d certs"
	snapshotRestoreFormat = "auto: before restoring snapshot #%d"
)

var (
	snapshotSyncNote    = regexp.MustCompile(`^auto: before sync — ([0-9]+) proxies, ([0-9]+) redirects, ([0-9]+) passthrough, ([0-9]+) certs$`)
	snapshotRestoreNote = regexp.MustCompile(`^auto: before restoring snapshot #([0-9]+)$`)
)

// Translate known automatic notes at display time, including snapshots created
// before localization. Manual notes and unknown formats are user-visible data.
func snapshotDisplayNote(lang string, snapshot models.ConfigSnapshot) string {
	if snapshot.Source != models.SnapshotSourceAuto {
		return snapshot.Note
	}
	switch snapshot.Note {
	case "auto: before Prometheus metrics sync":
		return tFunc(lang, "snapshots.note.metrics")
	case "auto: before layer4 sync":
		return tFunc(lang, "snapshots.note.layer4")
	}
	if counts := snapshotSyncNote.FindStringSubmatch(snapshot.Note); counts != nil {
		return tFunc(lang, "snapshots.note.sync", "proxies", counts[1], "redirects", counts[2], "passthrough", counts[3], "certs", counts[4])
	}
	if restore := snapshotRestoreNote.FindStringSubmatch(snapshot.Note); restore != nil {
		return tFunc(lang, "snapshots.note.restore", "id", restore[1])
	}
	return snapshot.Note
}
