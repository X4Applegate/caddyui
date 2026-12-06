// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #158 review: GetUserByEmail matches by the database's rules (and
// lowercases with strings.ToLower), so a look-alike address can find an
// account. GetUserByExactEmail must only ever return the account whose
// stored address is the one asked for, byte for byte.

func TestGetUserByExactEmailSQLite(t *testing.T) {
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	id, err := models.CreateUser(conn, "admin@kodak.com", "x", "", models.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	// The folding GetUserByEmail does, on every backend.
	for _, variant := range []string{"ADMİN@kodak.com", "admin@Kodak.com"} {
		if u, err := models.GetUserByEmail(conn, variant); err != nil || u.ID != id {
			t.Fatalf("precondition: GetUserByEmail(%q) = %v, %v; expected the folded match", variant, u, err)
		}
		if _, err := models.GetUserByExactEmail(conn, variant); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("GetUserByExactEmail(%q): err = %v, want ErrNoRows", variant, err)
		}
	}
	if u, err := models.GetUserByExactEmail(conn, "admin@kodak.com"); err != nil || u.ID != id {
		t.Errorf("exact address: %v, %v", u, err)
	}
	if _, err := models.GetUserByExactEmail(conn, "ADMIN@kodak.com"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("GetUserByExactEmail does not fold case itself: err = %v", err)
	}
}

func TestGetUserByExactEmailMariaDB(t *testing.T) {
	dsn := os.Getenv("CADDYUI_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("CADDYUI_TEST_MARIADB_DSN is not set")
	}
	conn, err := appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cleanMariaDBTestTables(t, conn)
	defer cleanMariaDBTestTables(t, conn)

	id, err := models.CreateUser(conn, "admin@example.com", "x", "", models.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{
		"admin@exämple.com", // accent in the domain: a different, registrable domain
		"ádmin@example.com",
		"ａdmin@example.com", // full-width
		"ADMİN@example.com",
		"Admin@Example.com",
		"admin@example.com ", // PAD SPACE collation
	} {
		u, err := models.GetUserByEmail(conn, variant)
		if err != nil || u.ID != id {
			t.Fatalf("precondition: MariaDB no longer folds %q to the account (%v, %v); this test proves nothing", variant, u, err)
		}
		if _, err := models.GetUserByExactEmail(conn, variant); !errors.Is(err, models.ErrEmailOnlyFoldMatch) {
			t.Errorf("GetUserByExactEmail(%q): err = %v, want ErrEmailOnlyFoldMatch", variant, err)
		}
	}
	if u, err := models.GetUserByExactEmail(conn, "admin@example.com"); err != nil || u.ID != id {
		t.Errorf("exact address: %v, %v", u, err)
	}
	// The other direction: an account with an accented address is not the
	// plain one.
	cleanMariaDBTestTables(t, conn)
	if _, err := models.CreateUser(conn, "ádmin@exämple.com", "x", "", models.RoleView); err != nil {
		t.Fatal(err)
	}
	if _, err := models.GetUserByExactEmail(conn, "admin@example.com"); !errors.Is(err, models.ErrEmailOnlyFoldMatch) {
		t.Errorf("plain address against an accented account: err = %v, want ErrEmailOnlyFoldMatch", err)
	}
}
