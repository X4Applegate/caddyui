// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1186: password reset requests and completed resets are written to the
// Activity Log, and the reset mail is sent off the request so a known
// address does not answer measurably slower than an unknown one.

func t1186Server(t *testing.T) *Server {
	t.Helper()
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := models.CreateUser(conn, "admin@example.com", "x", "Admin", models.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return &Server{DB: conn}
}

func t1186Post(s *Server, h http.HandlerFunc, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.9:4444"
	req.Header.Set("X-Forwarded-For", "198.51.100.1") // untrusted peer: must be ignored
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

type t1186Row struct{ actor, action, target, detail string }

func t1186Rows(t *testing.T, db *sql.DB, action string) []t1186Row {
	t.Helper()
	rows, err := db.Query(`SELECT actor, action, target, detail FROM activity_log WHERE action = ? ORDER BY id`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []t1186Row
	for rows.Next() {
		var r t1186Row
		if err := rows.Scan(&r.actor, &r.action, &r.target, &r.detail); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestT1186ResetIsAuditedAndMailIsAsync(t *testing.T) {
	s := t1186Server(t)
	release := make(chan struct{})
	bodies := make(chan string, 4)
	prev := sendPasswordResetEmail
	sendPasswordResetEmail = func(_ *sql.DB, _, _, body string) error {
		<-release // a slow relay
		bodies <- body
		return nil
	}
	defer func() { sendPasswordResetEmail = prev }()

	start := time.Now()
	rec := t1186Post(s, s.postForgotPassword, "/forgot-password", url.Values{"email": {"admin@example.com"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/forgot-password?sent=1" {
		t.Fatalf("forgot-password: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("handler waited for the mail (%v)", d)
	}
	t1186Post(s, s.postForgotPassword, "/forgot-password", url.Values{"email": {"nobody@example.com\nforged"}})
	close(release)
	resetMailWG.Wait()

	req := t1186Rows(t, s.DB, "password_reset_request")
	if len(req) != 2 {
		t.Fatalf("password_reset_request rows = %+v", req)
	}
	if req[0].actor != "admin@example.com" || req[0].target != "ip:203.0.113.9" {
		t.Errorf("known-address row = %+v", req[0])
	}
	if req[1].actor != `nobody@example.com\nforged` || req[1].target != "ip:203.0.113.9" {
		t.Errorf("unknown-address row = %+v", req[1])
	}

	body := <-bodies
	tok := regexp.MustCompile(`token=([0-9a-f]{64})`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatalf("no token in mail: %q", body)
	}
	rec = t1186Post(s, s.postResetPassword, "/reset-password", url.Values{
		"token": {tok[1]}, "password": {"n3w-passw0rd"}, "confirm_password": {"n3w-passw0rd"},
	})
	if rec.Header().Get("Location") != "/login?reset=1" {
		t.Fatalf("reset: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	done := t1186Rows(t, s.DB, "password_reset")
	if len(done) != 1 || done[0].actor != "admin@example.com" || done[0].target != "ip:203.0.113.9" {
		t.Fatalf("password_reset rows = %+v", done)
	}
	if v, _ := models.GetSetting(s.DB, fmt.Sprintf("pw_reset_%x", sha256.Sum256([]byte(tok[1])))); v != "" {
		t.Errorf("token not consumed: %q", v)
	}
}

func TestT1186ResetMailFloodIsBounded(t *testing.T) {
	s := t1186Server(t)
	release := make(chan struct{})
	var calls int
	var mu = make(chan struct{}, 1)
	prev := sendPasswordResetEmail
	sendPasswordResetEmail = func(_ *sql.DB, _, _, _ string) error {
		mu <- struct{}{}
		calls++
		<-mu
		<-release
		return nil
	}
	defer func() { sendPasswordResetEmail = prev }()
	for i := 0; i < 3*cap(resetMailSlots); i++ {
		t1186Post(s, s.postForgotPassword, "/forgot-password", url.Values{"email": {"admin@example.com"}})
	}
	close(release)
	resetMailWG.Wait()
	if calls > cap(resetMailSlots) {
		t.Fatalf("%d mails in flight, cap %d", calls, cap(resetMailSlots))
	}
}
