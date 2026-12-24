// SPDX-License-Identifier: Apache-2.0

package auth_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/auth"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// useOffsetZone makes the process run in a zone whose name is its offset, as
// with TZ=Asia/Colombo. A fixed zone keeps the test independent of tzdata.
func useOffsetZone(t *testing.T) {
	t.Helper()
	old := time.Local
	time.Local = time.FixedZone("+0530", 5*3600+1800)
	t.Cleanup(func() { time.Local = old })
}

// Reported in #303: with TZ=Asia/Colombo nobody could sign in, and the server
// list stopped loading after the first health check.
func TestStoredTimesReadBackInOffsetNamedZone(t *testing.T) {
	useOffsetZone(t)
	conn, uid := newDB(t)

	for name, create := range map[string]func() (string, time.Time, error){
		"default": func() (string, time.Time, error) { return auth.CreateSession(conn, uid) },
		"ttl":     func() (string, time.Time, error) { return auth.CreateSessionWithTTL(conn, uid, time.Hour) },
	} {
		token, _, err := create()
		if err != nil {
			t.Fatal(err)
		}
		if u, err := auth.UserFromSession(conn, token); err != nil || u == nil || u.ID != uid {
			t.Errorf("%s session did not resolve: %v", name, err)
		}
	}

	id, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "edge", AdminURL: "http://192.0.2.1:2019", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := models.SetCaddyServerStatus(conn, id, models.CaddyServerStatusOnline, &now); err != nil {
		t.Fatal(err)
	}
	srv, err := models.GetCaddyServer(conn, id)
	if err != nil {
		t.Fatalf("server unreadable after a health check: %v", err)
	}
	if !srv.LastContactAt.Valid || !srv.LastContactAt.Time.Equal(now.Round(0)) {
		t.Errorf("last contact = %v, want %v", srv.LastContactAt, now)
	}

	exp := now.Add(24 * time.Hour)
	if _, err := models.CreateAPIToken(conn, uid, "ci", "hash", models.TokenScopeFull, &exp); err != nil {
		t.Fatal(err)
	}
	if _, err := models.GetAPITokenByHash(conn, "hash"); err != nil {
		t.Errorf("API tokens unreadable: %v", err)
	}
}

// Rows an older version already stored in the unreadable form are cleared
// when the database opens. Rows in a readable form stay.
func TestOpenRepairsUnreadableStoredTimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddyui.db")
	conn, err := appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := models.CreateUser(conn, "user@example.com", "x", "User", models.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	newServer := func(name string) int64 {
		id, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: name, AdminURL: "http://192.0.2.1:2019", Type: models.CaddyServerTypeManaged})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	broken, good := newServer("broken"), newServer("good")
	future := time.Now().Add(time.Hour)
	offset := future.In(time.FixedZone("+0545", 5*3600+2700))
	monotonic := offset.String() + " m=+1.500000001" // as stored from time.Now()
	named := future.In(time.FixedZone("-03", -3*3600))
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE caddy_servers SET last_contact_at = ? WHERE id = ?`, monotonic, broken)
	exec(`UPDATE caddy_servers SET last_contact_at = ? WHERE id = ?`, named, good)
	exec(`INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)`, auth.HashSessionToken("dead"), uid, offset)
	exec(`INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)`, auth.HashSessionToken("live"), uid, named)
	exec(`INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)`, auth.HashSessionToken("utc"), uid, future.UTC())
	if _, err := models.GetCaddyServer(conn, broken); err == nil {
		t.Fatal("test setup: the stored time is readable, so this does not reproduce the bug")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	conn, err = appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if s, err := models.GetCaddyServer(conn, broken); err != nil || s.LastContactAt.Valid {
		t.Errorf("unreadable last contact not cleared: %v %v", s, err)
	}
	if s, err := models.GetCaddyServer(conn, good); err != nil || !s.LastContactAt.Valid {
		t.Errorf("readable last contact lost: %v %v", s, err)
	}
	for _, token := range []string{"live", "utc"} {
		if u, err := auth.UserFromSession(conn, token); err != nil || u == nil {
			t.Errorf("readable session %q lost: %v", token, err)
		}
	}
	var n int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil || n != 2 {
		t.Errorf("sessions left = %d (%v), want 2", n, err)
	}
}
