// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// A password reset link is only ever mailed to the account's own stored
// address, and only when the submitted address is exactly that address.
// On MariaDB the collation makes admin@exämple.com find admin@example.com;
// the link must not be mailed to the look-alike domain.

func forgotPassword(t *testing.T, s *Server, email string) []string {
	t.Helper()
	var (
		mu   sync.Mutex
		sent []string
	)
	prev := sendPasswordResetEmail
	sendPasswordResetEmail = func(_ *sql.DB, to, _, _ string) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, to)
		return nil
	}
	defer func() { sendPasswordResetEmail = prev }()
	form := url.Values{"email": {email}}
	req := httptest.NewRequest(http.MethodPost, "/forgot-password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.postForgotPassword(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/forgot-password?sent=1" {
		t.Fatalf("forgot-password: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	resetMailWG.Wait() // T-1186: the mail is sent off the request
	mu.Lock()
	defer mu.Unlock()
	return sent
}

func checkResetRecipients(t *testing.T, s *Server, lookAlikes []string) {
	t.Helper()
	if _, err := models.CreateUser(s.DB, "admin@example.com", "x", "Admin", models.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	for _, email := range lookAlikes {
		if sent := forgotPassword(t, s, email); len(sent) != 0 {
			t.Errorf("%q: reset link mailed to %q", email, sent)
		}
	}
	for _, email := range []string{"admin@example.com", " Admin@Example.COM "} {
		if sent := forgotPassword(t, s, email); len(sent) != 1 || sent[0] != "admin@example.com" {
			t.Errorf("%q: reset mailed to %q, want exactly the stored address", email, sent)
		}
	}
	// The response never says whether the address exists.
	if sent := forgotPassword(t, s, "nobody@example.com"); len(sent) != 0 {
		t.Errorf("mailed for an unknown address: %q", sent)
	}
}

func TestForgotPasswordMailsOnlyTheStoredAddress(t *testing.T) {
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkResetRecipients(t, &Server{DB: conn}, []string{"ádmin@example.com", "admin@exämple.com"})
}

func TestForgotPasswordMailsOnlyTheStoredAddressMariaDB(t *testing.T) {
	dsn := os.Getenv("CADDYUI_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("CADDYUI_TEST_MARIADB_DSN is not set")
	}
	conn, err := appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	clean := func() {
		_, _ = conn.Exec(`SET FOREIGN_KEY_CHECKS=0`)
		for _, tbl := range []string{"sessions", "activity_log", "users", "settings"} {
			if _, err := conn.Exec("DELETE FROM `" + tbl + "`"); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = conn.Exec(`SET FOREIGN_KEY_CHECKS=1`)
	}
	clean()
	defer clean()
	s := &Server{DB: conn}
	if u, err := models.GetUserByEmail(conn, "admin@exämple.com"); err == nil && u != nil {
		t.Fatal("stale data in the test database")
	}
	checkResetRecipients(t, s, []string{"admin@exämple.com", "ádmin@example.com", "ａdmin@example.com", "admin@example.com\u200b"})
}
